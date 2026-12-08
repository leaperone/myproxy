mod appearance;
mod file_dialog;
#[cfg(target_os = "macos")]
mod lite_host;
mod onboard;
mod runtime_client;
mod runtime_labels;
mod sparkle;
#[cfg(target_os = "macos")]
mod tray;
mod ui;

use gpui_kit::component::{Root, TitleBar};
use gpui_kit::*;

use myproxy::host_control;
use myproxy::login_item;
use myproxy::strategy::Strategy;
use myproxy::supervisor::Supervisor;

use runtime_client::RuntimeClient;
use ui::AppView;

gpui_kit::actions!(app, [About, CheckForUpdates, CloseWindow, Quit]);

struct AppRuntimeBackend(RuntimeClient);

impl Global for AppRuntimeBackend {}

#[cfg(target_os = "macos")]
fn parse_host_pid(args: &[String]) -> Option<i32> {
    args.windows(2)
        .find(|pair| pair[0] == "--host-pid")
        .and_then(|pair| pair[1].parse::<i32>().ok())
        .filter(|&pid| pid > 1)
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let host_control_launch = args.iter().any(|arg| arg == "--host-control");
    #[cfg(target_os = "macos")]
    let ui_window_launch = args.iter().any(|arg| arg == "--ui-window");

    myproxy::log::init();

    #[cfg(target_os = "macos")]
    if ui_window_launch {
        run_ephemeral_ui_window(parse_host_pid(&args));
        return;
    }

    let _instance_guard = match myproxy::instance::InstanceGuard::acquire() {
        Ok(Some(guard)) => guard,
        Ok(None) => {
            myproxy::log::info("main", "another myproxy instance is already running");
            if !host_control_launch {
                let _ = host_control::request_open_window();
            }
            return;
        }
        Err(err) => {
            myproxy::log::error("main", format!("acquire instance lock failed: {err}"));
            return;
        }
    };
    myproxy::log::info("main", "myproxy start");
    let strategy = Strategy::load().unwrap_or_else(|err| {
        myproxy::log::error("main", format!("load strategy failed: {err:#}"));
        Strategy::default()
    });
    myproxy::log::set_developer(strategy.developer_mode);
    myproxy::log::info(
        "main",
        format!(
            "launch login={} silent={} lite={} connect={}",
            strategy.launch_at_login,
            strategy.silent_launch,
            strategy.lite_mode,
            strategy.connect_on_launch
        ),
    );
    if let Err(err) = login_item::sync(strategy.launch_at_login) {
        myproxy::log::warn("login", format!("{err:#}"));
    }
    let lite = strategy.lite_mode;
    Supervisor::shared().adopt_running(
        strategy.tun,
        strategy.system_extension,
        strategy.mixed_port,
    );
    Supervisor::shared().sync_wanted_on_launch();

    #[cfg(target_os = "macos")]
    if lite {
        lite_host::run(strategy, host_control_launch);
        return;
    }

    let show_window = !host_control_launch && !lite && !strategy.silent_launch;
    let app = gpui_kit::application().with_assets(gpui_kit::assets::Assets);
    app.on_reopen(show_main_window);
    app.run(move |cx| {
        cx.set_global(AppRuntimeBackend(RuntimeClient::local()));
        gpui_kit::init(cx);
        install_app_menu(cx);
        appearance::apply_saved(None, cx);
        #[cfg(target_os = "macos")]
        {
            if lite {
                set_accessory(true);
            }
            tray::install(cx);
            host_control::set_host_actions(host_control::HostActions {
                open_window: std::sync::Arc::new(tray::request_open_window),
                check_updates: std::sync::Arc::new(sparkle::check),
                set_update_channel: std::sync::Arc::new(sparkle::set_channel),
                on_shutdown_succeeded: std::sync::Arc::new(tray::request_quit),
            });
        }
        sparkle::set_channel(strategy.update_channel.unwrap_or_default());
        sparkle::init();
        if let Err(err) = host_control::start() {
            myproxy::log::error("host-control", format!("start failed: {err:#}"));
        }
        cx.on_window_closed(move |cx, _| {
            if cx.windows().is_empty() {
                Supervisor::set_ui_visible(false);
                myproxy::network_extension::clear_activity_port_cache();
                #[cfg(target_os = "macos")]
                {
                    let lite_now = Strategy::load().map(|s| s.lite_mode).unwrap_or(lite);
                    if lite_now {
                        set_accessory(true);
                    }
                }
            }
        })
        .detach();
        if strategy.connect_on_launch && !host_control_launch {
            let strategy = strategy.clone();
            cx.background_executor()
                .spawn(async move {
                    if let Err(err) = Supervisor::shared().connect(&strategy) {
                        myproxy::log::error("main", format!("connect on launch failed: {err:#}"));
                    }
                })
                .detach();
        }
        if show_window {
            cx.spawn(async move |cx| {
                cx.update(|cx| {
                    open_main_window(cx);
                });
            })
            .detach();
        }
    });
}

#[cfg(target_os = "macos")]
fn run_ephemeral_ui_window(host_pid: Option<i32>) {
    let strategy = Strategy::load().unwrap_or_default();
    myproxy::log::set_developer(strategy.developer_mode);
    myproxy::log::info("ui-window", format!("start host_pid={host_pid:?}"));

    if let Some(pid) = host_pid {
        // `--ui-window` is spawned as a direct child of Lite Host, so checking
        // `getppid()` avoids PID-reuse false positives when the Host already exited.
        if unsafe { libc::getppid() } != pid {
            myproxy::log::info("ui-window", format!("host pid={pid} already exited"));
            return;
        }
        let armed = myproxy::process::watch_pid_exit(pid, move |exited| {
            myproxy::log::info("ui-window", format!("host pid={exited} exited; closing UI"));
            std::process::exit(0);
        });
        if !armed && unsafe { libc::getppid() } != pid {
            myproxy::log::info("ui-window", format!("host pid={pid} exited before watch armed"));
            return;
        }
    }

    let app = gpui_kit::application().with_assets(gpui_kit::assets::Assets);
    app.on_reopen(show_main_window);
    app.run(move |cx| {
        cx.set_global(AppRuntimeBackend(RuntimeClient::remote()));
        gpui_kit::init(cx);
        install_app_menu(cx);
        appearance::apply_saved(None, cx);
        set_accessory(false);
        cx.on_window_closed(move |cx, _| {
            if cx.windows().is_empty() {
                cx.quit();
            }
        })
        .detach();
        cx.spawn(async move |cx| {
            cx.update(|cx| {
                cx.activate(true);
                open_main_window(cx);
            });
        })
        .detach();
    });
}

fn runtime_client_from(cx: &App) -> RuntimeClient {
    cx.try_global::<AppRuntimeBackend>()
        .map(|backend| backend.0.clone())
        .unwrap_or_else(RuntimeClient::local)
}

fn window_options() -> WindowOptions {
    WindowOptions {
        window_bounds: Some(WindowBounds::Windowed(Bounds {
            origin: point(px(96.), px(72.)),
            size: size(px(1120.), px(740.)),
        })),
        window_min_size: Some(size(px(880.), px(560.))),
        ..TitleBar::window_options()
    }
}

fn open_main_window(cx: &mut App) {
    let client = runtime_client_from(cx);
    cx.open_window(window_options(), |window, cx| {
        window.set_window_title("MyProxy");
        let view = cx.new(|cx| AppView::new(window, cx, client));
        cx.new(|cx| Root::new(view, window, cx))
    })
    .expect("failed to open window");
}

fn install_app_menu(cx: &mut App) {
    cx.on_action(|_: &About, _cx| show_about());
    cx.on_action(|_: &CheckForUpdates, cx| runtime_client_from(cx).check_for_updates());
    cx.on_action(|_: &CloseWindow, cx| close_window(cx));
    cx.on_action(|_: &Quit, cx| quit_app(cx));
    cx.bind_keys([
        KeyBinding::new("cmd-w", CloseWindow, None),
        KeyBinding::new("cmd-q", Quit, None),
    ]);
    cx.set_menus([
        Menu::new("MyProxy").items([
            MenuItem::action("About MyProxy", About),
            MenuItem::action("Check for Updates…", CheckForUpdates).disabled(!sparkle::available()),
            MenuItem::separator(),
            MenuItem::action("Quit MyProxy", Quit),
        ]),
        Menu::new("Window").items([MenuItem::action("Close Window", CloseWindow)]),
    ]);
}

pub(crate) fn show_about() {
    #[cfg(target_os = "macos")]
    {
        use objc::runtime::Object;
        use objc::{class, msg_send, sel, sel_impl};
        unsafe {
            let app: *mut Object = msg_send![class!(NSApplication), sharedApplication];
            if app.is_null() {
                return;
            }
            let _: () =
                msg_send![app, orderFrontStandardAboutPanel: std::ptr::null_mut::<Object>()];
        }
    }
}

pub(crate) fn quit_app(cx: &mut App) {
    use std::sync::atomic::{AtomicBool, Ordering};
    // A repeated cmd-q would time out behind the first shutdown and report a false failure.
    static QUITTING: AtomicBool = AtomicBool::new(false);
    if QUITTING.swap(true, Ordering::SeqCst) {
        return;
    }
    let client = runtime_client_from(cx);
    cx.spawn(async move |cx| {
        let result = cx
            .background_executor()
            .spawn(async move { client.shutdown() })
            .await;
        cx.update(|cx| match result {
            Ok(()) => cx.quit(),
            Err(err) => {
                QUITTING.store(false, Ordering::SeqCst);
                myproxy::log::error("main", format!("shutdown failed: {err:#}"));
                show_main_window(cx);
                if let Some(handle) = cx.windows().first() {
                    let _ = handle.update(cx, |_, window, cx| {
                        let _ = window.prompt(
                            PromptLevel::Critical,
                            "尚未完成断开，应用保持运行",
                            Some(&format!("{err:#}\n请检查设置中的接管状态，再重试退出。")),
                            &["知道了"],
                            cx,
                        );
                    });
                }
            }
        });
    })
    .detach();
}

fn close_window(cx: &mut App) {
    if let Some(handle) = cx.active_window().or_else(|| cx.windows().first().copied()) {
        let _ = handle.update(cx, |_, window, _| window.remove_window());
    }
}

pub(crate) fn show_main_window(cx: &mut App) {
    #[cfg(target_os = "macos")]
    set_accessory(false);
    // A tray click or reopen does not make the app frontmost, so its window never gets key events.
    cx.activate(true);
    let handles = cx.windows();
    if handles.is_empty() {
        open_main_window(cx);
        return;
    }
    for handle in handles {
        let _ = handle.update(cx, |_, window, _| {
            window.activate_window();
        });
    }
}

#[cfg(target_os = "macos")]
fn set_accessory(accessory: bool) {
    use objc::runtime::Object;
    use objc::{class, msg_send, sel, sel_impl};

    unsafe {
        let app: *mut Object = msg_send![class!(NSApplication), sharedApplication];
        if app.is_null() {
            return;
        }
        let policy: i64 = if accessory { 1 } else { 0 };
        let _: objc::runtime::BOOL = msg_send![app, setActivationPolicy: policy];
    }
}
