use std::collections::VecDeque;
use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Waker};

use gpui_kit::*;
use tray_icon::menu::{Menu, MenuEvent, MenuItem, PredefinedMenuItem};
use tray_icon::{
    Icon, MouseButton as TrayMouseButton, MouseButtonState, TrayIcon, TrayIconBuilder,
    TrayIconEvent,
};

use myproxy::network_extension;
use myproxy::strategy::Strategy;
use myproxy::supervisor::{OperationState, Supervisor};

static DISPATCHING: AtomicBool = AtomicBool::new(false);
static TRAY_UI_QUEUE: std::sync::OnceLock<Arc<WakeQueue<TraySignal>>> = std::sync::OnceLock::new();

pub fn request_open_window() {
    if let Some(queue) = TRAY_UI_QUEUE.get() {
        queue.push(TraySignal::OpenWindow);
    }
}

pub fn request_quit() {
    if let Some(queue) = TRAY_UI_QUEUE.get() {
        queue.push(TraySignal::Quit);
    }
}

struct TrayKeepAlive {
    tray: TrayIcon,
    status: MenuItem,
    toggle: MenuItem,
    apply: MenuItem,
}

impl Global for TrayKeepAlive {}

#[derive(Clone, PartialEq, Eq)]
struct MenuFace {
    busy: bool,
    status: String,
    action: String,
    tooltip: String,
}

enum TraySignal {
    Icon(TrayIconEvent),
    Menu(MenuEvent),
    Face(MenuFace),
    StateChanged,
    OpenWindow,
    Quit,
}

/// Zero-dependency event-driven async queue that wakes GPUI tasks immediately
/// on tray/menu/state events with zero periodic polling while idle.
struct WakeQueue<T> {
    inner: Mutex<(VecDeque<T>, Option<Waker>)>,
}

impl<T> WakeQueue<T> {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            inner: Mutex::new((VecDeque::new(), None)),
        })
    }

    fn push(&self, item: T) {
        let waker = {
            let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            guard.0.push_back(item);
            guard.1.take()
        };
        if let Some(waker) = waker {
            waker.wake();
        }
    }

    fn drain_all(&self) -> Vec<T> {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        guard.0.drain(..).collect()
    }

    fn wait_next(self: &Arc<Self>) -> WaitNext<T> {
        WaitNext {
            queue: Arc::clone(self),
        }
    }
}

struct WaitNext<T> {
    queue: Arc<WakeQueue<T>>,
}

impl<T> Future for WaitNext<T> {
    type Output = Vec<T>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let mut guard = self.queue.inner.lock().unwrap_or_else(|e| e.into_inner());
        if !guard.0.is_empty() {
            return Poll::Ready(guard.0.drain(..).collect());
        }
        guard.1 = Some(cx.waker().clone());
        Poll::Pending
    }
}

/// Simple async wake flag used to interrupt the adaptive health sleep early
/// whenever a connect/apply/disconnect/visibility transition occurs.
struct WakeSignal {
    inner: Mutex<(bool, Option<Waker>)>,
}

impl WakeSignal {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            inner: Mutex::new((false, None)),
        })
    }

    fn notify(&self) {
        let waker = {
            let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            guard.0 = true;
            guard.1.take()
        };
        if let Some(waker) = waker {
            waker.wake();
        }
    }

    fn wait(self: &Arc<Self>) -> WaitSignal {
        WaitSignal {
            signal: Arc::clone(self),
        }
    }
}

struct WaitSignal {
    signal: Arc<WakeSignal>,
}

impl Future for WaitSignal {
    type Output = ();

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
        let mut guard = self.signal.inner.lock().unwrap_or_else(|e| e.into_inner());
        if guard.0 {
            guard.0 = false;
            return Poll::Ready(());
        }
        guard.1 = Some(cx.waker().clone());
        Poll::Pending
    }
}

struct RaceFuture<A, B> {
    a: Pin<Box<A>>,
    b: Pin<Box<B>>,
}

impl<A: Future, B: Future> Future for RaceFuture<A, B> {
    type Output = ();

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
        if self.a.as_mut().poll(cx).is_ready() || self.b.as_mut().poll(cx).is_ready() {
            return Poll::Ready(());
        }
        Poll::Pending
    }
}

pub fn install(cx: &mut App) {
    let initial = menu_face();
    match build_tray() {
        Ok(tray) => {
            tray.apply(&initial);
            cx.set_global(tray);
        }
        Err(err) => myproxy::log::warn("tray", format!("menu bar icon failed: {err:#}")),
    }

    let ui_queue = WakeQueue::<TraySignal>::new();
    let _ = TRAY_UI_QUEUE.set(Arc::clone(&ui_queue));
    let health_wake = WakeSignal::new();

    // Push OS tray/menu events directly into the async queue (0 idle wakeups/sec).
    {
        let q = Arc::clone(&ui_queue);
        TrayIconEvent::set_event_handler(Some(move |event| {
            q.push(TraySignal::Icon(event));
        }));
    }
    {
        let q = Arc::clone(&ui_queue);
        MenuEvent::set_event_handler(Some(move |event| {
            q.push(TraySignal::Menu(event));
        }));
    }
    {
        let q = Arc::clone(&ui_queue);
        let hw = Arc::clone(&health_wake);
        Supervisor::set_state_wake_hook(Arc::new(move || {
            q.push(TraySignal::StateChanged);
            hw.notify();
        }));
    }

    // Adaptive background health & menu-face observer. Sleeps cleanly for up to
    // 15s in steady healthy background or 60s when disconnected, waking
    // immediately on any state transition.
    let face_queue = Arc::clone(&ui_queue);
    let wake_for_health = Arc::clone(&health_wake);
    cx.spawn(async move |cx| loop {
        let delay = cx
            .background_executor()
            .spawn(async move {
                myproxy::process::set_thread_utility_qos();
                let supervisor = Supervisor::shared();
                if !supervisor.is_busy() {
                    supervisor.observe();
                }
                let face = menu_face();
                let delay = supervisor.next_health_delay();
                (face, delay)
            })
            .await;
        face_queue.push(TraySignal::Face(delay.0));
        let timer = cx.background_executor().timer(delay.1);
        let wake = wake_for_health.wait();
        RaceFuture {
            a: Box::pin(timer),
            b: Box::pin(wake),
        }
        .await;
    })
    .detach();

    // Event-driven UI dispatcher for tray clicks, menu actions, and face updates.
    let last = Arc::new(Mutex::new(initial));
    let event_queue = Arc::clone(&ui_queue);
    cx.spawn(async move |cx| loop {
        let mut signals = event_queue.wait_next().await;
        // Coalesce any burst that arrived while waking.
        signals.extend(event_queue.drain_all());

        let mut clicks = Vec::new();
        let mut menus = Vec::new();
        let mut latest_face: Option<MenuFace> = None;
        let mut state_changed = false;
        let mut open_window = false;
        let mut quit_now = false;
        for signal in signals {
            match signal {
                TraySignal::Icon(ev) => clicks.push(ev),
                TraySignal::Menu(ev) => menus.push(ev),
                TraySignal::Face(face) => latest_face = Some(face),
                TraySignal::StateChanged => state_changed = true,
                TraySignal::OpenWindow => open_window = true,
                TraySignal::Quit => quit_now = true,
            }
        }

        if state_changed && latest_face.is_none() {
            let busy_now =
                DISPATCHING.load(Ordering::Acquire) || Supervisor::local_operation_in_progress();
            if busy_now {
                let mut current = last.lock().expect("tray menu face").clone();
                if !current.busy {
                    current.status = "正在处理操作…".into();
                }
                current.busy = true;
                current.action = "处理中…".into();
                latest_face = Some(current);
            }
        }

        if clicks.is_empty()
            && menus.is_empty()
            && latest_face.is_none()
            && !open_window
            && !quit_now
        {
            continue;
        }

        cx.update(|cx| {
            if quit_now {
                cx.quit();
                return;
            }
            if open_window {
                crate::show_main_window(cx);
            }
            for event in clicks {
                handle_tray_event(event, cx);
            }
            for event in menus {
                handle_menu_event(event, cx);
            }
            if let Some(mut face) = latest_face {
                if DISPATCHING.load(Ordering::Acquire) || Supervisor::local_operation_in_progress()
                {
                    if !face.busy {
                        face.status = "正在处理操作…".into();
                    }
                    face.busy = true;
                    face.action = "处理中…".into();
                }
                let mut displayed = last.lock().expect("tray menu face");
                if *displayed != face {
                    if let Some(tray) = cx.try_global::<TrayKeepAlive>() {
                        tray.apply(&face);
                    }
                    *displayed = face;
                }
            }
        });
    })
    .detach();
}

fn build_tray() -> anyhow::Result<TrayKeepAlive> {
    let status = MenuItem::with_id("status", "未连接", false, None);
    let toggle = MenuItem::with_id("toggle", "连接", true, None);
    let open = MenuItem::with_id("open", "打开窗口", true, None);
    let apply = MenuItem::with_id("apply", "应用", true, None);
    let about = MenuItem::with_id("about", "关于 MyProxy", true, None);
    let updates = MenuItem::with_id("updates", "检查更新", true, None);
    let quit = MenuItem::with_id("quit", "退出", true, None);
    let menu = Menu::new();
    menu.append(&status)?;
    menu.append(&PredefinedMenuItem::separator())?;
    menu.append(&toggle)?;
    menu.append(&open)?;
    menu.append(&PredefinedMenuItem::separator())?;
    menu.append(&apply)?;
    menu.append(&updates)?;
    menu.append(&about)?;
    menu.append(&PredefinedMenuItem::separator())?;
    menu.append(&quit)?;
    let tray = TrayIconBuilder::new()
        .with_tooltip("MyProxy")
        .with_icon(template_icon())
        .with_icon_as_template(true)
        .with_menu(Box::new(menu))
        .with_menu_on_left_click(false)
        .build()?;
    Ok(TrayKeepAlive {
        tray,
        status,
        toggle,
        apply,
    })
}

impl TrayKeepAlive {
    fn apply(&self, face: &MenuFace) {
        self.status.set_text(&face.status);
        self.toggle.set_text(&face.action);
        self.toggle.set_enabled(!face.busy);
        self.apply.set_enabled(!face.busy);
        if let Err(err) = self.tray.set_tooltip(Some(&face.tooltip)) {
            myproxy::log::debug("tray", format!("tooltip failed: {err:#}"));
        }
    }
}

fn menu_face() -> MenuFace {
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
    MenuFace {
        busy,
        action: if busy {
            "处理中…"
        } else if wanted {
            "断开"
        } else {
            "连接"
        }
        .into(),
        tooltip: format!("MyProxy · {status}"),
        status,
    }
}

fn handle_tray_event(event: TrayIconEvent, cx: &mut App) {
    let TrayIconEvent::Click {
        button: TrayMouseButton::Left,
        button_state: MouseButtonState::Up,
        ..
    } = event
    else {
        return;
    };
    crate::show_main_window(cx);
}

fn handle_menu_event(event: MenuEvent, cx: &mut App) {
    match event.id.as_ref() {
        "open" => crate::show_main_window(cx),
        "about" => crate::show_about(),
        "toggle" | "apply" => {
            if Supervisor::shared().is_busy() || DISPATCHING.swap(true, Ordering::AcqRel) {
                return;
            }
            let apply = event.id.as_ref() == "apply";
            let disconnect = !apply && Supervisor::shared().wanted();
            if let Some(tray) = cx.try_global::<TrayKeepAlive>() {
                tray.status.set_text(if apply {
                    "正在应用策略…"
                } else if disconnect {
                    "正在断开…"
                } else {
                    "正在连接…"
                });
                tray.toggle.set_text("处理中…");
                tray.toggle.set_enabled(false);
                tray.apply.set_enabled(false);
            }
            cx.background_executor()
                .spawn(async move {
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
                        myproxy::log::error("tray", format!("operation failed: {err:#}"));
                    }
                    DISPATCHING.store(false, Ordering::Release);
                    Supervisor::notify_state_changed();
                })
                .detach();
        }
        "updates" => crate::sparkle::check(),
        "quit" => crate::quit_app(cx),
        _ => {}
    }
}

fn template_icon() -> Icon {
    const SIZE: u32 = 32;
    let mut rgba = vec![0u8; (SIZE * SIZE * 4) as usize];
    let center = (SIZE as f32 - 1.0) / 2.0;
    for y in 0..SIZE {
        for x in 0..SIZE {
            let dx = x as f32 - center;
            let dy = y as f32 - center;
            let r = (dx * dx + dy * dy).sqrt();
            let ring = r > 9.0 && r < 13.5;
            let gap = dy < -2.0 && dx.abs() < 4.5 && r < 13.5;
            if ring && !gap {
                let i = ((y * SIZE + x) * 4) as usize;
                rgba[i] = 0;
                rgba[i + 1] = 0;
                rgba[i + 2] = 0;
                rgba[i + 3] = 255;
            }
        }
    }
    Icon::from_rgba(rgba, SIZE, SIZE).expect("tray icon")
}
