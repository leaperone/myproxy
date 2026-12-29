//! Process lookup and shutdown shared by the bundled helpers' owners.

use std::io::Read;
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use crate::log;

/// Runs a command and returns its stdout. A reader thread drains the pipe,
/// so large output cannot stall the child, and a child that outlives
/// `timeout` is killed and reaped.
pub fn output_within(command: &mut Command, timeout: Duration) -> std::io::Result<Vec<u8>> {
    let mut child = command
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()?;
    let mut stdout = child.stdout.take().expect("stdout was piped");
    let reader = std::thread::spawn(move || {
        let mut output = Vec::new();
        let _ = stdout.read_to_end(&mut output);
        output
    });
    let deadline = Instant::now() + timeout;
    loop {
        match child.try_wait() {
            Ok(Some(_)) => return Ok(reader.join().unwrap_or_default()),
            Ok(None) if Instant::now() < deadline => {
                std::thread::sleep(Duration::from_millis(20));
            }
            stuck => {
                let _ = child.kill();
                let _ = child.wait();
                let _ = reader.join();
                return Err(stuck.err().unwrap_or_else(|| {
                    std::io::Error::new(std::io::ErrorKind::TimedOut, "command timed out")
                }));
            }
        }
    }
}

/// Returns whether the process is gone.
pub fn terminate_pid(pid: i32) -> bool {
    unsafe {
        libc::kill(pid, libc::SIGTERM);
    }
    if wait_for_pid_exit(pid) {
        return true;
    }
    unsafe {
        libc::kill(pid, libc::SIGKILL);
    }
    wait_for_pid_exit(pid)
}

fn wait_for_pid_exit(pid: i32) -> bool {
    let alive = || unsafe {
        // Reap it first if it is our own exited child; a zombie still answers kill(0).
        libc::waitpid(pid, std::ptr::null_mut(), libc::WNOHANG);
        libc::kill(pid, 0) == 0
    };
    let deadline = Instant::now() + Duration::from_secs(3);
    while alive() {
        if Instant::now() >= deadline {
            return false;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    true
}

pub fn pids_named(name: &str) -> Vec<i32> {
    let Ok(output) = Command::new(pgrep_bin()).arg("-x").arg(name).output() else {
        log::warn("process", format!("pgrep unavailable while looking for {name}"));
        return Vec::new();
    };
    parse_pid_lines(&output.stdout)
}

pub fn parse_pid_lines(bytes: &[u8]) -> Vec<i32> {
    String::from_utf8_lossy(bytes)
        .lines()
        .filter_map(|line| line.trim().parse().ok())
        .filter(|pid| *pid > 1)
        .collect()
}

pub fn process_command(pid: i32) -> Option<String> {
    let output = Command::new("/bin/ps")
        .args(["-ww", "-o", "command=", "-p", &pid.to_string()])
        .output()
        .ok()?;
    let command = String::from_utf8_lossy(&output.stdout).trim().to_string();
    (!command.is_empty()).then_some(command)
}

/// One `ps` row of a process this app owns.
#[derive(Debug, PartialEq)]
pub struct ResourceSample {
    pub name: &'static str,
    pub rss_kb: u64,
    pub cpu_percent: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct KernelMbufSample {
    pub clusters_2k_used: u64,
    pub clusters_2k_total: u64,
    pub denied: u64,
}

pub(crate) fn kernel_mbuf_sample() -> Option<KernelMbufSample> {
    #[cfg(target_os = "macos")]
    {
        let output = Command::new("/usr/sbin/netstat").arg("-m").output().ok()?;
        if !output.status.success() {
            return None;
        }
        parse_netstat_m(&String::from_utf8_lossy(&output.stdout))
    }
    #[cfg(not(target_os = "macos"))]
    {
        None
    }
}

#[cfg(any(test, target_os = "macos"))]
fn parse_netstat_m(output: &str) -> Option<KernelMbufSample> {
    let mut clusters_2k = None;
    let mut denied = 0;
    for line in output.lines() {
        let trimmed = line.trim();
        if trimmed.contains("mbuf 2KB clusters in use") {
            let token = trimmed.split_whitespace().next()?;
            let (used, total) = token.split_once('/')?;
            clusters_2k = Some((used.parse::<u64>().ok()?, total.parse::<u64>().ok()?));
        } else if trimmed.contains("requests for memory denied") {
            if let Some(count) = trimmed
                .split_whitespace()
                .next()
                .and_then(|token| token.parse::<u64>().ok())
            {
                denied = count;
            }
        }
    }
    let (clusters_2k_used, clusters_2k_total) = clusters_2k?;
    Some(KernelMbufSample {
        clusters_2k_used,
        clusters_2k_total,
        denied,
    })
}

/// Memory and CPU of the app, the bundled core, the Tailscale node, and the
/// System Extension, so a leak or a spin shows up in the log over time.
pub fn resource_samples() -> Vec<ResourceSample> {
    #[cfg(target_os = "macos")]
    {
        return macos_resource_samples();
    }
    #[cfg(not(target_os = "macos"))]
    {
        let Ok(output) = Command::new("/bin/ps")
            .args(["-axww", "-o", "pid=,rss=,pcpu=,comm="])
            .output()
        else {
            return Vec::new();
        };
        let own = [
            ("mihomo", crate::paths::bundled_mihomo()),
            ("tailscaled", crate::paths::bundled_tailscaled()),
        ];
        parse_resource_samples(
            &String::from_utf8_lossy(&output.stdout),
            std::process::id(),
            &own,
        )
    }
}

#[cfg(target_os = "macos")]
fn macos_resource_samples() -> Vec<ResourceSample> {
    use std::collections::HashMap;
    use std::sync::atomic::{AtomicI32, Ordering};
    use std::sync::{LazyLock, Mutex};

    static PREV_CPU: LazyLock<Mutex<HashMap<i32, (u64, Instant)>>> =
        LazyLock::new(|| Mutex::new(HashMap::new()));
    static EXTENSION_PID: AtomicI32 = AtomicI32::new(0);
    static EXTENSION_LAST_SCAN: LazyLock<Mutex<Option<Instant>>> =
        LazyLock::new(|| Mutex::new(None));

    let now = Instant::now();
    let mut targets: Vec<(&'static str, i32)> = Vec::with_capacity(4);
    targets.push(("myproxy", std::process::id() as i32));

    let mihomo_path = crate::paths::bundled_mihomo();
    if let Some(pid) = crate::paths::pid_path()
        .ok()
        .and_then(|p| read_pid_file(&p))
        .filter(|&pid| pid_matches_path(pid, &mihomo_path))
    {
        targets.push(("mihomo", pid));
    }

    let tailscaled_path = crate::paths::bundled_tailscaled();
    if let Some(pid) = crate::paths::data_dir()
        .ok()
        .map(|d| d.join("tailscale").join("tailscaled.pid"))
        .and_then(|p| read_pid_file(&p))
        .filter(|&pid| pid_matches_path(pid, &tailscaled_path))
    {
        targets.push(("tailscaled", pid));
    }

    let cached_ext = EXTENSION_PID.load(Ordering::Relaxed);
    let ext_pid = if cached_ext > 1 && pid_path_ends_with(cached_ext, "/MyproxyNetworkExtension") {
        Some(cached_ext)
    } else {
        let should_scan = EXTENSION_LAST_SCAN
            .lock()
            .ok()
            .map(|mut last| {
                let due = last.is_none_or(|t| now.duration_since(t) >= Duration::from_secs(30));
                if due {
                    *last = Some(now);
                }
                due
            })
            .unwrap_or(false);
        if should_scan {
            let found = find_pid_ending_with("/MyproxyNetworkExtension");
            EXTENSION_PID.store(found.unwrap_or(0), Ordering::Relaxed);
            found
        } else {
            None
        }
    };
    if let Some(pid) = ext_pid {
        targets.push(("extension", pid));
    }

    let mut prev_map = PREV_CPU
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    let mut live_pids = Vec::with_capacity(targets.len());
    let mut samples = Vec::with_capacity(targets.len());
    let mut ps_fallback: Vec<(&'static str, i32)> = Vec::new();

    for (name, pid) in targets {
        let Some((rss_kb, cpu_ns)) = macos_pid_task_stats(pid) else {
            // Root-owned processes (System Extension, setuid TUN mihomo) reject
            // non-root `proc_pidinfo(PROC_PIDTASKINFO)`; fall back to a targeted
            // `ps -p` for just those PIDs so metrics still record them.
            ps_fallback.push((name, pid));
            continue;
        };
        live_pids.push(pid);
        let pct = match prev_map.insert(pid, (cpu_ns, now)) {
            Some((prev_ns, prev_at)) => {
                let wall_ns = now.duration_since(prev_at).as_nanos() as u64;
                if wall_ns > 0 && cpu_ns >= prev_ns {
                    ((cpu_ns - prev_ns) as f64 / wall_ns as f64) * 100.0
                } else {
                    0.0
                }
            }
            None => 0.0,
        };
        samples.push(ResourceSample {
            name,
            rss_kb,
            cpu_percent: format!("{pct:.1}"),
        });
    }
    prev_map.retain(|pid, _| live_pids.contains(pid));
    drop(prev_map);

    if !ps_fallback.is_empty() {
        let pid_arg = ps_fallback
            .iter()
            .map(|(_, pid)| pid.to_string())
            .collect::<Vec<_>>()
            .join(",");
        if let Ok(output) = Command::new("/bin/ps")
            .args(["-o", "pid=,rss=,pcpu=", "-p", &pid_arg])
            .output()
        {
            for line in String::from_utf8_lossy(&output.stdout).lines() {
                let mut fields = line.split_whitespace();
                let (Some(pid_s), Some(rss_s), Some(cpu_s)) =
                    (fields.next(), fields.next(), fields.next())
                else {
                    continue;
                };
                if let Ok(pid) = pid_s.parse::<i32>() {
                    if let Some((name, _)) = ps_fallback.iter().find(|(_, p)| *p == pid) {
                        samples.push(ResourceSample {
                            name,
                            rss_kb: rss_s.parse().unwrap_or(0),
                            cpu_percent: cpu_s.to_string(),
                        });
                    }
                }
            }
        }
    }
    samples.sort_by_key(|sample| sample.name);
    samples
}

#[cfg(target_os = "macos")]
fn read_pid_file(path: &Path) -> Option<i32> {
    std::fs::read_to_string(path)
        .ok()?
        .trim()
        .parse::<i32>()
        .ok()
        .filter(|&pid| pid > 1)
}

#[cfg(target_os = "macos")]
fn macos_pid_path(pid: i32) -> Option<String> {
    let mut buf = [0u8; libc::PROC_PIDPATHINFO_MAXSIZE as usize];
    let len = unsafe {
        libc::proc_pidpath(
            pid,
            buf.as_mut_ptr() as *mut libc::c_void,
            buf.len() as u32,
        )
    };
    if len <= 0 {
        return None;
    }
    std::str::from_utf8(&buf[..len as usize])
        .ok()
        .map(str::to_owned)
}

#[cfg(target_os = "macos")]
fn pid_matches_path(pid: i32, expected: &Path) -> bool {
    macos_pid_path(pid).is_some_and(|actual| Path::new(&actual) == expected)
}

#[cfg(target_os = "macos")]
fn pid_path_ends_with(pid: i32, suffix: &str) -> bool {
    macos_pid_path(pid).is_some_and(|actual| actual.ends_with(suffix))
}

#[cfg(target_os = "macos")]
fn find_pid_ending_with(suffix: &str) -> Option<i32> {
    let bytes = unsafe { libc::proc_listallpids(std::ptr::null_mut(), 0) };
    if bytes <= 0 {
        return None;
    }
    let count = (bytes as usize) + 64;
    let mut pids = vec![0i32; count];
    let filled = unsafe {
        libc::proc_listallpids(
            pids.as_mut_ptr() as *mut libc::c_void,
            (pids.len() * std::mem::size_of::<i32>()) as libc::c_int,
        )
    };
    if filled <= 0 {
        return None;
    }
    let n = (filled as usize).min(pids.len());
    for &pid in &pids[..n] {
        if pid > 1 && pid_path_ends_with(pid, suffix) {
            return Some(pid);
        }
    }
    None
}

#[cfg(target_os = "macos")]
fn mach_ticks_to_ns(ticks: u64) -> u64 {
    use std::sync::OnceLock;
    #[repr(C)]
    struct MachTimebaseInfo {
        numer: u32,
        denom: u32,
    }
    unsafe extern "C" {
        fn mach_timebase_info(info: *mut MachTimebaseInfo) -> i32;
    }
    static TIMEBASE: OnceLock<(u64, u64)> = OnceLock::new();
    let &(numer, denom) = TIMEBASE.get_or_init(|| {
        let mut info = MachTimebaseInfo { numer: 1, denom: 1 };
        unsafe {
            mach_timebase_info(&mut info);
        }
        (u64::from(info.numer.max(1)), u64::from(info.denom.max(1)))
    });
    ((u128::from(ticks) * u128::from(numer)) / u128::from(denom)) as u64
}

#[cfg(target_os = "macos")]
fn macos_pid_task_stats(pid: i32) -> Option<(u64, u64)> {
    let mut info: libc::proc_taskinfo = unsafe { std::mem::zeroed() };
    let size = std::mem::size_of::<libc::proc_taskinfo>() as libc::c_int;
    let ret = unsafe {
        libc::proc_pidinfo(
            pid,
            libc::PROC_PIDTASKINFO,
            0,
            (&mut info as *mut libc::proc_taskinfo) as *mut libc::c_void,
            size,
        )
    };
    if ret != size {
        return None;
    }
    let rss_kb = info.pti_resident_size / 1024;
    let cpu_ticks = info.pti_total_user.saturating_add(info.pti_total_system);
    Some((rss_kb, mach_ticks_to_ns(cpu_ticks)))
}

/// Lowers the calling background thread's macOS scheduling QoS to Utility so
/// background polling prefers Apple Silicon efficiency cores.
#[cfg(target_os = "macos")]
pub fn set_thread_utility_qos() {
    unsafe {
        libc::pthread_set_qos_class_self_np(libc::qos_class_t::QOS_CLASS_UTILITY, 0);
    }
}

#[cfg(not(target_os = "macos"))]
pub fn set_thread_utility_qos() {}

/// Event-driven child/peer process exit monitor. On macOS it blocks inside a
/// single `kqueue(EVFILT_PROC | NOTE_EXIT)` thread with zero timer polling and
/// notifies listeners in milliseconds when a watched PID exits.
#[cfg(target_os = "macos")]
mod exit_monitor {
    use std::collections::HashMap;
    use std::os::fd::RawFd;
    use std::sync::{Mutex, OnceLock};

    type Callback = Box<dyn FnOnce(i32) + Send + 'static>;

    struct Monitor {
        kq: RawFd,
        callbacks: Mutex<HashMap<i32, Vec<Callback>>>,
    }

    static MONITOR: OnceLock<Option<Monitor>> = OnceLock::new();

    fn init() -> Option<Monitor> {
        let kq = unsafe { libc::kqueue() };
        if kq < 0 {
            crate::log::warn("process", "kqueue unavailable for exit monitor");
            return None;
        }
        unsafe {
            libc::fcntl(kq, libc::F_SETFD, libc::FD_CLOEXEC);
        }
        let spawn = std::thread::Builder::new()
            .name("kqueue-proc-watch".into())
            .spawn(move || run_loop(kq));
        if let Err(err) = spawn {
            crate::log::warn("process", format!("spawn kqueue watcher failed: {err}"));
            unsafe {
                libc::close(kq);
            }
            return None;
        }
        Some(Monitor {
            kq,
            callbacks: Mutex::new(HashMap::new()),
        })
    }

    fn run_loop(kq: RawFd) {
        super::set_thread_utility_qos();
        let mut events: [libc::kevent; 16] = unsafe { std::mem::zeroed() };
        loop {
            let count = unsafe {
                libc::kevent(
                    kq,
                    std::ptr::null(),
                    0,
                    events.as_mut_ptr(),
                    events.len() as libc::c_int,
                    std::ptr::null(),
                )
            };
            if count < 0 {
                let err = std::io::Error::last_os_error();
                if err.kind() == std::io::ErrorKind::Interrupted {
                    continue;
                }
                std::thread::sleep(std::time::Duration::from_millis(200));
                continue;
            }
            for event in &events[..count as usize] {
                if event.filter == libc::EVFILT_PROC {
                    let pid = event.ident as i32;
                    fire_callbacks(pid);
                }
            }
        }
    }

    fn fire_callbacks(pid: i32) {
        let Some(monitor) = MONITOR.get().and_then(Option::as_ref) else {
            return;
        };
        let callbacks = {
            let mut guard = monitor.callbacks.lock().unwrap_or_else(|e| e.into_inner());
            guard.remove(&pid)
        };
        if let Some(callbacks) = callbacks {
            for cb in callbacks {
                cb(pid);
            }
        }
    }

    pub fn watch_pid_exit(pid: i32, on_exit: Callback) -> bool {
        if pid <= 1 {
            return false;
        }
        let Some(monitor) = MONITOR.get_or_init(init).as_ref() else {
            return false;
        };
        let immediate_callbacks = {
            let mut guard = monitor.callbacks.lock().unwrap_or_else(|e| e.into_inner());
            let entry = guard.entry(pid).or_default();
            let first = entry.is_empty();
            entry.push(on_exit);
            if !first {
                return true;
            }
            let change = libc::kevent {
                ident: pid as libc::uintptr_t,
                filter: libc::EVFILT_PROC,
                flags: libc::EV_ADD | libc::EV_ENABLE | libc::EV_ONESHOT,
                fflags: libc::NOTE_EXIT,
                data: 0,
                udata: std::ptr::null_mut(),
            };
            let result = unsafe {
                libc::kevent(
                    monitor.kq,
                    &change,
                    1,
                    std::ptr::null_mut(),
                    0,
                    std::ptr::null(),
                )
            };
            if result == 0 {
                return true;
            }
            let err = std::io::Error::last_os_error();
            let callbacks = guard.remove(&pid);
            if err.raw_os_error() == Some(libc::ESRCH) {
                callbacks
            } else {
                crate::log::warn(
                    "process",
                    format!("kqueue EVFILT_PROC watch pid={pid} failed: {err}"),
                );
                None
            }
        };
        if let Some(callbacks) = immediate_callbacks {
            for cb in callbacks {
                cb(pid);
            }
        }
        false
    }
}

/// Registers a one-shot callback invoked when `pid` exits.
/// On macOS this uses `kqueue(EVFILT_PROC | NOTE_EXIT)` with zero polling.
/// If `pid` already exited (`ESRCH`), the callback runs immediately and returns `false`.
pub fn watch_pid_exit(pid: i32, on_exit: impl FnOnce(i32) + Send + 'static) -> bool {
    #[cfg(target_os = "macos")]
    {
        exit_monitor::watch_pid_exit(pid, Box::new(on_exit))
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = (pid, on_exit);
        false
    }
}

#[cfg(any(test, not(target_os = "macos")))]
fn parse_resource_samples(
    ps: &str,
    own_pid: u32,
    own: &[(&'static str, std::path::PathBuf)],
) -> Vec<ResourceSample> {
    let mut samples = Vec::new();
    for line in ps.lines() {
        let mut fields = line.split_whitespace();
        let (Some(pid), Some(rss), Some(cpu)) = (fields.next(), fields.next(), fields.next())
        else {
            continue;
        };
        let command = fields.collect::<Vec<_>>().join(" ");
        let name = if pid.parse() == Ok(own_pid) {
            "myproxy"
        } else if command.ends_with("/MyproxyNetworkExtension") {
            "extension"
        } else if let Some((name, _)) = own.iter().find(|(_, path)| Path::new(&command) == path) {
            name
        } else {
            continue;
        };
        samples.push(ResourceSample {
            name,
            rss_kb: rss.parse().unwrap_or(0),
            cpu_percent: cpu.to_string(),
        });
    }
    samples.sort_by_key(|sample| sample.name);
    samples
}

fn pgrep_bin() -> &'static str {
    if Path::new("/usr/bin/pgrep").is_file() {
        "/usr/bin/pgrep"
    } else {
        "pgrep"
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn output_within_returns_stdout_and_kills_a_stuck_child() {
        let mut echo = Command::new("/bin/echo");
        echo.arg("ok");
        assert_eq!(output_within(&mut echo, Duration::from_secs(5)).unwrap(), b"ok\n");

        let mut sleep = Command::new("/bin/sleep");
        sleep.arg("30");
        let started = Instant::now();
        let error = output_within(&mut sleep, Duration::from_millis(100)).unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::TimedOut);
        assert!(started.elapsed() < Duration::from_secs(5));
    }

    #[test]
    fn parse_netstat_m_extracts_clusters_and_denials() {
        let normal = "1024/8192 mbufs in use:\n\
                      512/4096 mbuf 2KB clusters in use\n\
                      12000 KB allocated to network (12.0% in use)\n";
        assert_eq!(
            parse_netstat_m(normal),
            Some(KernelMbufSample {
                clusters_2k_used: 512,
                clusters_2k_total: 4096,
                denied: 0,
            })
        );

        let pressured = "29571/226970 mbufs in use:\n\
                         13075/16776 mbuf 2KB clusters in use\n\
                         10 requests for memory denied\n";
        assert_eq!(
            parse_netstat_m(pressured),
            Some(KernelMbufSample {
                clusters_2k_used: 13075,
                clusters_2k_total: 16776,
                denied: 10,
            })
        );

        assert_eq!(parse_netstat_m(""), None);
        assert_eq!(parse_netstat_m("10 requests for memory denied\n"), None);
        assert_eq!(
            parse_netstat_m("abc/16776 mbuf 2KB clusters in use\n"),
            None
        );
        assert_eq!(parse_netstat_m("13075 mbuf 2KB clusters in use\n"), None);
    }

    #[test]
    fn resource_samples_keep_only_owned_processes() {
        let own = [("mihomo", std::path::PathBuf::from("/Apps/my proxy.app/mihomo"))];
        let ps = "  10  1824   0.0 /Apps/my proxy.app/myproxy\n\
                  11 62304   0.5 /Apps/my proxy.app/mihomo\n\
                  12 18608   0.4 /Library/SystemExtensions/X/MyproxyNetworkExtension\n\
                  13 99999   9.9 /usr/local/bin/mihomo\n";
        let samples = parse_resource_samples(ps, 10, &own);
        let names: Vec<_> = samples.iter().map(|sample| sample.name).collect();
        assert_eq!(names, ["extension", "mihomo", "myproxy"]);
        assert_eq!(samples[1].rss_kb, 62304);
        assert_eq!(samples[1].cpu_percent, "0.5");
    }

    use super::*;

    #[test]
    fn terminating_an_own_child_does_not_wait_out_the_zombie() {
        let child = Command::new("/bin/sleep").arg("30").spawn().unwrap();
        let started = Instant::now();
        assert!(terminate_pid(child.id() as i32));
        assert!(started.elapsed() < Duration::from_secs(1));
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn kqueue_exit_monitor_notifies_immediately_on_child_exit_and_esrch() {
        use std::sync::{Arc, Condvar, Mutex};

        let mut child = Command::new("/bin/sleep")
            .arg("30")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn sleep");
        let pid = child.id() as i32;
        let state = Arc::new((Mutex::new(None::<i32>), Condvar::new()));
        let signal = Arc::clone(&state);
        assert!(watch_pid_exit(pid, move |exited| {
            let mut slot = signal.0.lock().unwrap();
            *slot = Some(exited);
            signal.1.notify_all();
        }));

        let killed_at = Instant::now();
        let _ = child.kill();
        let _ = child.wait();

        let (lock, cvar) = &*state;
        let guard = lock.lock().unwrap();
        let (guard, _) = cvar
            .wait_timeout_while(guard, Duration::from_secs(2), |slot| slot.is_none())
            .unwrap();
        assert_eq!(*guard, Some(pid));
        assert!(
            killed_at.elapsed() < Duration::from_millis(500),
            "kqueue exit took {:?}",
            killed_at.elapsed()
        );

        let fired = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let fired_clone = Arc::clone(&fired);
        assert!(!watch_pid_exit(pid, move |_| {
            fired_clone.store(true, std::sync::atomic::Ordering::Release);
        }));
        assert!(fired.load(std::sync::atomic::Ordering::Acquire));
    }
}
