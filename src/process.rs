//! Process lookup and shutdown shared by the bundled helpers' owners.

use std::path::Path;
use std::process::Command;
use std::time::{Duration, Instant};

use crate::log;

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

/// Memory and CPU of the app, the bundled core, the Tailscale node, and the
/// System Extension, so a leak or a spin shows up in the log over time.
pub fn resource_samples() -> Vec<ResourceSample> {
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
}
