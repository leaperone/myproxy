//! Process lookup and shutdown shared by the bundled helpers' owners.

use std::path::Path;
use std::process::Command;
use std::time::{Duration, Instant};

use crate::log;

/// Returns whether the process is gone.
pub fn terminate_pid(pid: i32) -> bool {
    let alive = || unsafe {
        // Reap it first if it is our own exited child; a zombie still answers kill(0).
        libc::waitpid(pid, std::ptr::null_mut(), libc::WNOHANG);
        libc::kill(pid, 0) == 0
    };
    unsafe {
        libc::kill(pid, libc::SIGTERM);
    }
    wait_for_pid_exit(pid);
    if alive() {
        unsafe {
            libc::kill(pid, libc::SIGKILL);
        }
        wait_for_pid_exit(pid);
    }
    !alive()
}

pub fn wait_for_pid_exit(pid: i32) {
    let deadline = Instant::now() + Duration::from_secs(3);
    while unsafe { libc::kill(pid, 0) == 0 } && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(50));
    }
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

fn pgrep_bin() -> &'static str {
    if Path::new("/usr/bin/pgrep").is_file() {
        "/usr/bin/pgrep"
    } else {
        "pgrep"
    }
}
