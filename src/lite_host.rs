//! Pure AppKit + Rust Lite Host runtime (macOS).
//!
//! Runs when `strategy.lite_mode` is enabled without ever initializing GPUI,
//! Metal, CoreText, or `gpui_kit::Assets`. All proxy supervision, Network
//! Extension lifecycle, Sparkle updates, and `host_control` IPC stay in this
//! low-footprint process, while the full GPUI window runs on demand in an
//! ephemeral `--ui-window` child process that exits when closed.

use std::ffi::{c_void, CString};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex, OnceLock};

use myproxy::host_control::{self, HostActions};
use myproxy::network_extension;
use myproxy::process;
use myproxy::strategy::{InboundMode, Strategy};
use myproxy::supervisor::{OperationState, Supervisor};

const ACTION_OPEN_WINDOW: i32 = 1;
const ACTION_TOGGLE: i32 = 2;
const ACTION_APPLY: i32 = 3;
const ACTION_ABOUT: i32 = 4;
const ACTION_UPDATES: i32 = 5;
const ACTION_QUIT: i32 = 6;
const ACTION_SET_MIXED_MODE: i32 = 7;
const ACTION_SET_EXTENSION_MODE: i32 = 8;

#[repr(C)]
struct MyproxyLiteMenuState {
    status_text: *const std::os::raw::c_char,
    toggle_text: *const std::os::raw::c_char,
    tooltip: *const std::os::raw::c_char,
    busy: i32,
    updates_available: i32,
    mixed_mode: i32,
    extension_mode: i32,
    extension_enabled: i32,
}

extern "C" {
    fn myproxy_lite_host_run(
        action_cb: extern "C" fn(i32, i32),
        populate_cb: extern "C" fn(),
        ready_cb: extern "C" fn(),
    );
    fn myproxy_lite_host_update_menu(state: *const MyproxyLiteMenuState);
    fn myproxy_lite_host_show_about();
    fn myproxy_lite_host_show_error_alert(
        title: *const std::os::raw::c_char,
        message: *const std::os::raw::c_char,
    );
    fn myproxy_lite_host_terminate();
    fn myproxy_lite_host_cancel_terminate();
    fn myproxy_lite_host_activate_pid(pid: i32) -> i32;
    #[allow(dead_code)]
    fn myproxy_lite_host_dispatch_main(callback: extern "C" fn(*mut c_void), ctx: *mut c_void);
}

#[derive(Clone, PartialEq, Eq)]
struct CachedMenuSnapshot {
    status: String,
    toggle: String,
    tooltip: String,
    busy: bool,
    mixed_mode: i32,
    extension_mode: i32,
    extension_enabled: bool,
}

static DISPATCHING: AtomicBool = AtomicBool::new(false);
static QUITTING: AtomicBool = AtomicBool::new(false);
static HEALTH_SIGNAL: OnceLock<(Mutex<u64>, Condvar)> = OnceLock::new();
static UI_CHILD: OnceLock<Mutex<Option<Child>>> = OnceLock::new();
static CACHED_MENU: OnceLock<Mutex<Option<CachedMenuSnapshot>>> = OnceLock::new();
static STARTUP_CHANNEL: OnceLock<myproxy::updates::UpdateChannel> = OnceLock::new();

fn health_signal() -> &'static (Mutex<u64>, Condvar) {
    HEALTH_SIGNAL.get_or_init(|| (Mutex::new(0), Condvar::new()))
}

fn ui_child_slot() -> &'static Mutex<Option<Child>> {
    UI_CHILD.get_or_init(|| Mutex::new(None))
}

fn wake_health_loop() {
    let (lock, cvar) = health_signal();
    if let Ok(mut seq) = lock.lock() {
        *seq = seq.wrapping_add(1);
        cvar.notify_all();
    }
}

fn mode_to_tag(mode: InboundMode) -> i32 {
    match mode {
        InboundMode::Rule => 0,
        InboundMode::Proxy => 1,
        InboundMode::Global => 2,
        InboundMode::Direct => 3,
    }
}

fn tag_to_mode(tag: i32) -> Option<InboundMode> {
    match tag {
        0 => Some(InboundMode::Rule),
        1 => Some(InboundMode::Proxy),
        2 => Some(InboundMode::Global),
        3 => Some(InboundMode::Direct),
        _ => None,
    }
}

fn sanitize_c_string(text: &str) -> CString {
    CString::new(text.replace('\0', " ")).unwrap_or_else(|_| CString::new("").expect("empty"))
}

fn compute_menu_snapshot() -> CachedMenuSnapshot {
    let supervisor = Supervisor::shared();
    let operation = supervisor.operation_state();
    let busy = operation.is_busy() || DISPATCHING.load(Ordering::Acquire);
    let health = supervisor.last_health();
    let runtime = supervisor.runtime_identity();
    let wanted = supervisor.wanted();

    let mut status = match operation {
        OperationState::Connecting => "正在连接…".into(),
        OperationState::Applying => "正在应用策略…".into(),
        OperationState::Disconnecting => "正在断开…".into(),
        _ if busy => "正在处理操作…".into(),
        _ if health.ready && runtime.is_some() => {
            let automatic_enabled = supervisor.applied_system_extension();
            let automatic = if automatic_enabled {
                let extension = network_extension::status();
                crate::runtime_labels::automatic_proxy_status(&extension, true)
            } else {
                "未开启"
            };
            let scope = runtime
                .map(|identity| {
                    if identity.mixed_lan {
                        "局域网可用"
                    } else {
                        "仅本机可用"
                    }
                })
                .unwrap_or("仅本机可用");
            format!("已连接 · 手动代理可用 · 自动代理{automatic} · {scope}")
        }
        _ if wanted => health.note.clone().unwrap_or_else(|| "代理正在恢复".into()),
        _ => health.note.clone().unwrap_or_else(|| "未连接".into()),
    };
    if !busy && operation == OperationState::Error {
        status = health
            .note
            .unwrap_or_else(|| "上次操作失败，请在窗口查看详情".into());
    }

    let toggle = if busy {
        "处理中…"
    } else if wanted {
        "断开"
    } else {
        "连接"
    }
    .to_string();
    let tooltip = format!("MyProxy · {status}");
    let strategy = Strategy::load().unwrap_or_default();
    CachedMenuSnapshot {
        status,
        toggle,
        tooltip,
        busy,
        mixed_mode: mode_to_tag(strategy.mixed_mode),
        extension_mode: mode_to_tag(strategy.extension_mode),
        extension_enabled: strategy.system_extension,
    }
}

fn apply_menu_snapshot(snap: &CachedMenuSnapshot) {
    let c_status = sanitize_c_string(&snap.status);
    let c_toggle = sanitize_c_string(&snap.toggle);
    let c_tooltip = sanitize_c_string(&snap.tooltip);
    let state = MyproxyLiteMenuState {
        status_text: c_status.as_ptr(),
        toggle_text: c_toggle.as_ptr(),
        tooltip: c_tooltip.as_ptr(),
        busy: i32::from(snap.busy),
        updates_available: i32::from(crate::sparkle::available()),
        mixed_mode: snap.mixed_mode,
        extension_mode: snap.extension_mode,
        extension_enabled: i32::from(snap.extension_enabled),
    };
    unsafe {
        myproxy_lite_host_update_menu(&state);
    }
}

/// Computes menu state off the main thread and pushes to AppKit only when changed
/// (or when `force` is set).
fn refresh_menu_state_bg(force: bool) {
    let snap = compute_menu_snapshot();
    {
        let mut cache = CACHED_MENU
            .get_or_init(|| Mutex::new(None))
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if !force && cache.as_ref() == Some(&snap) {
            return;
        }
        *cache = Some(snap.clone());
    }
    apply_menu_snapshot(&snap);
}

/// Fast non-blocking menu population called on the AppKit main thread inside
/// `menuWillOpen:`. Reads the cached snapshot immediately (zero disk/FFI stall)
/// and triggers an asynchronous background refresh so any external changes
/// appear without blocking menu display.
fn populate_menu_from_cache() {
    let cached = CACHED_MENU
        .get_or_init(|| Mutex::new(None))
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .clone();
    if let Some(snap) = cached {
        apply_menu_snapshot(&snap);
    }
    let _ = std::thread::Builder::new()
        .name("lite-menu-refresh".into())
        .spawn(|| {
            process::set_thread_utility_qos();
            refresh_menu_state_bg(true);
        });
}

pub fn open_or_focus_ui_window() {
    let mut slot = ui_child_slot().lock().unwrap_or_else(|e| e.into_inner());
    if let Some(child) = slot.as_mut() {
        match child.try_wait() {
            Ok(None) => {
                // Child is already alive (possibly still finishing AppKit startup);
                // never spawn a duplicate or leak this Child handle.
                let pid = child.id() as i32;
                drop(slot);
                if unsafe { myproxy_lite_host_activate_pid(pid) } == 0 {
                    let _ = std::thread::Builder::new()
                        .name("lite-activate-retry".into())
                        .spawn(move || {
                            for _ in 0..8 {
                                std::thread::sleep(std::time::Duration::from_millis(120));
                                if unsafe { myproxy_lite_host_activate_pid(pid) } != 0 {
                                    return;
                                }
                            }
                        });
                }
                return;
            }
            Ok(Some(_)) | Err(_) => {
                *slot = None;
            }
        }
    }

    let Ok(exe) = std::env::current_exe() else {
        myproxy::log::error("lite-host", "locate current_exe failed for --ui-window");
        return;
    };
    let host_pid = std::process::id().to_string();
    match Command::new(exe)
        .args(["--ui-window", "--host-pid", &host_pid])
        .stdin(Stdio::null())
        .spawn()
    {
        Ok(child) => {
            let pid = child.id() as i32;
            myproxy::log::info("lite-host", format!("spawned --ui-window pid={pid}"));
            *slot = Some(child);
            drop(slot);
            process::watch_pid_exit(pid, move |exited| {
                reap_ui_child(exited);
            });
        }
        Err(err) => {
            myproxy::log::error("lite-host", format!("spawn --ui-window failed: {err}"));
        }
    }
}

fn reap_ui_child(exited_pid: i32) {
    let mut cleared = false;
    {
        let mut slot = ui_child_slot().lock().unwrap_or_else(|e| e.into_inner());
        if let Some(child) = slot.as_mut() {
            if child.id() as i32 == exited_pid {
                let _ = child.try_wait();
                *slot = None;
                cleared = true;
            }
        }
    }
    if cleared {
        Supervisor::set_ui_visible(false);
        network_extension::clear_activity_port_cache();
        myproxy::log::info(
            "lite-host",
            format!("--ui-window pid={exited_pid} exited; GPU/UI memory reclaimed"),
        );
    }
}

fn terminate_ui_child() {
    let child = ui_child_slot()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .take();
    if let Some(mut child) = child {
        let pid = child.id() as i32;
        unsafe {
            libc::kill(pid, libc::SIGTERM);
        }
        let _ = child.try_wait();
    }
}

fn spawn_toggle_or_apply(apply: bool) {
    if Supervisor::shared().is_busy() || DISPATCHING.swap(true, Ordering::AcqRel) {
        return;
    }
    let disconnect = !apply && Supervisor::shared().wanted();
    let _ = std::thread::Builder::new()
        .name("lite-action".into())
        .spawn(move || {
            process::set_thread_utility_qos();
            refresh_menu_state_bg(false);
            let supervisor = Supervisor::shared();
            let result = if disconnect {
                supervisor.disconnect()
            } else {
                Strategy::load().and_then(|strategy| {
                    if apply {
                        let cached = myproxy::catalog::Catalog::load()
                            .ok()
                            .is_some_and(|catalog| catalog.matches_strategy(&strategy));
                        if cached {
                            supervisor.apply_cached(&strategy).map(|_| ())
                        } else {
                            supervisor.apply(&strategy).map(|_| ())
                        }
                    } else {
                        supervisor.connect(&strategy)
                    }
                })
            };
            if let Err(err) = result {
                myproxy::log::error("lite-host", format!("menu operation failed: {err:#}"));
            }
            DISPATCHING.store(false, Ordering::Release);
            Supervisor::notify_state_changed();
        });
}

fn spawn_set_mode(is_extension: bool, tag: i32) {
    let Some(mode) = tag_to_mode(tag) else {
        return;
    };
    if Supervisor::shared().is_busy() || DISPATCHING.swap(true, Ordering::AcqRel) {
        return;
    }
    let _ = std::thread::Builder::new()
        .name("lite-mode-switch".into())
        .spawn(move || {
            process::set_thread_utility_qos();
            refresh_menu_state_bg(false);
            let result: anyhow::Result<()> = (|| {
                let mut strategy = Strategy::load()?;
                let changed = if is_extension {
                    if strategy.extension_mode == mode {
                        false
                    } else {
                        strategy.extension_mode = mode;
                        true
                    }
                } else if strategy.mixed_mode == mode {
                    false
                } else {
                    strategy.mixed_mode = mode;
                    true
                };
                if !changed {
                    return Ok(());
                }
                strategy.validate()?;
                strategy.save()?;
                let supervisor = Supervisor::shared();
                if supervisor.wanted() {
                    supervisor.apply_cached(&strategy)?;
                }
                Ok(())
            })();
            if let Err(err) = result {
                myproxy::log::error("lite-host", format!("mode switch failed: {err:#}"));
            }
            DISPATCHING.store(false, Ordering::Release);
            Supervisor::notify_state_changed();
        });
}

fn spawn_safe_quit() {
    if QUITTING.swap(true, Ordering::SeqCst) {
        return;
    }
    let spawned = std::thread::Builder::new()
        .name("lite-shutdown".into())
        .spawn(move || match Supervisor::shared().shutdown() {
            Ok(()) => {
                terminate_ui_child();
                unsafe {
                    myproxy_lite_host_terminate();
                }
            }
            Err(err) => {
                QUITTING.store(false, Ordering::SeqCst);
                myproxy::log::error("lite-host", format!("shutdown failed: {err:#}"));
                let title = sanitize_c_string("尚未完成断开，应用保持运行");
                let msg = sanitize_c_string(&format!(
                    "{err:#}\n请检查设置中的接管状态，再重试退出。"
                ));
                unsafe {
                    myproxy_lite_host_cancel_terminate();
                    myproxy_lite_host_show_error_alert(title.as_ptr(), msg.as_ptr());
                }
            }
        });
    if let Err(err) = spawned {
        QUITTING.store(false, Ordering::SeqCst);
        myproxy::log::error("lite-host", format!("spawn shutdown thread failed: {err}"));
        unsafe {
            myproxy_lite_host_cancel_terminate();
        }
    }
}

extern "C" fn on_menu_populate() {
    populate_menu_from_cache();
}

extern "C" fn on_app_did_finish_launching() {
    if let Some(&channel) = STARTUP_CHANNEL.get() {
        crate::sparkle::set_channel(channel);
    }
    crate::sparkle::init();
}

extern "C" fn on_menu_action(action: i32, arg: i32) {
    match action {
        ACTION_OPEN_WINDOW => open_or_focus_ui_window(),
        ACTION_TOGGLE => spawn_toggle_or_apply(false),
        ACTION_APPLY => spawn_toggle_or_apply(true),
        ACTION_ABOUT => unsafe { myproxy_lite_host_show_about() },
        ACTION_UPDATES => crate::sparkle::check(),
        ACTION_QUIT => spawn_safe_quit(),
        ACTION_SET_MIXED_MODE => spawn_set_mode(false, arg),
        ACTION_SET_EXTENSION_MODE => spawn_set_mode(true, arg),
        _ => {}
    }
}

fn start_event_driven_health_loop() {
    let _ = std::thread::Builder::new()
        .name("lite-health".into())
        .spawn(|| {
            process::set_thread_utility_qos();
            let supervisor = Supervisor::shared();
            let mut last_seq = {
                let (lock, _) = health_signal();
                *lock.lock().unwrap_or_else(|e| e.into_inner())
            };
            loop {
                let wanted = supervisor.wanted();
                if wanted && !supervisor.is_busy() {
                    supervisor.observe();
                }
                refresh_menu_state_bg(false);

                let delay = supervisor.next_lite_health_delay();
                let (lock, cvar) = health_signal();
                let guard = lock.lock().unwrap_or_else(|e| e.into_inner());
                let guard = match delay {
                    None => cvar
                        .wait_while(guard, |seq| *seq == last_seq)
                        .unwrap_or_else(|e| e.into_inner()),
                    Some(timeout) => {
                        let (g, _) = cvar
                            .wait_timeout_while(guard, timeout, |seq| *seq == last_seq)
                            .unwrap_or_else(|e| e.into_inner());
                        g
                    }
                };
                last_seq = *guard;
            }
        });
}

/// Runs the pure AppKit Lite Host event loop on the main thread (never returns
/// until the user quits cleanly).
pub fn run(strategy: Strategy, host_control_launch: bool) {
    myproxy::log::info("lite-host", "starting pure AppKit Lite Host (0 GPUI / 0 Metal)");
    Supervisor::set_ui_visible(false);
    Supervisor::set_state_wake_hook(Arc::new(wake_health_loop));

    host_control::set_host_actions(HostActions {
        open_window: Arc::new(open_or_focus_ui_window),
        check_updates: Arc::new(crate::sparkle::check),
        set_update_channel: Arc::new(crate::sparkle::set_channel),
        on_shutdown_succeeded: Arc::new(|| {
            terminate_ui_child();
            unsafe {
                myproxy_lite_host_terminate();
            }
        }),
    });

    let _ = STARTUP_CHANNEL.set(strategy.update_channel.unwrap_or_default());

    if let Err(err) = host_control::start() {
        myproxy::log::error("host-control", format!("start failed: {err:#}"));
    }

    start_event_driven_health_loop();

    if strategy.connect_on_launch && !host_control_launch {
        let connect_strategy = strategy.clone();
        let _ = std::thread::Builder::new()
            .name("lite-auto-connect".into())
            .spawn(move || {
                process::set_thread_utility_qos();
                if let Err(err) = Supervisor::shared().connect(&connect_strategy) {
                    myproxy::log::error("lite-host", format!("connect on launch failed: {err:#}"));
                }
            });
    }

    unsafe {
        myproxy_lite_host_run(
            on_menu_action,
            on_menu_populate,
            on_app_did_finish_launching,
        );
    }
}
