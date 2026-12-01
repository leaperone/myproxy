//! One text file with what a runtime report needs: status, resource use, and
//! the tail of every log. It leaves out `strategy.json` and `runtime.yaml`,
//! which hold subscription URLs and node credentials, and it redacts URLs
//! that carry a path, because tailscaled logs its login link.

use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};
#[cfg(target_os = "macos")]
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result};

use crate::{log, paths, process};

const APP_LINES: usize = 400;
const CORE_LINES: usize = 400;
const NODE_LINES: usize = 200;
#[cfg(target_os = "macos")]
const EXTENSION_LINES: usize = 400;
#[cfg(target_os = "macos")]
const EXTENSION_LOG_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(30);

pub fn default_path() -> Result<PathBuf> {
    let dir = dirs::download_dir()
        .or_else(|| dirs::home_dir().map(|home| home.join("Downloads")))
        .context("no Downloads directory")?;
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|elapsed| elapsed.as_secs())
        .unwrap_or(0);
    let stamp = log::utc_stamp(secs).replace(':', "");
    Ok(dir.join(format!("myproxy-diag-{stamp}.txt")))
}

/// Writes the report. `status` is the caller's runtime snapshot as JSON and
/// `flows` the System Extension's recent flows, one line each.
pub fn write(path: &Path, status: &serde_json::Value, flows: &[String]) -> Result<()> {
    let report = render(status, flows, &extension_log())?;
    fs::write(path, report).with_context(|| format!("write {}", path.display()))
}

fn render(status: &serde_json::Value, flows: &[String], extension: &str) -> Result<String> {
    let mut out = String::new();
    let _ = writeln!(out, "myproxy diagnostics, version {}", crate::updates::VERSION);
    let _ = writeln!(
        out,
        "This file lists connection destinations, process names, tailnet device names, the tailnet login name, and this machine's public address. The strategy and runtime config are left out, and URLs with a path or credentials are redacted from the log tails."
    );

    section(&mut out, "status");
    let _ = writeln!(
        out,
        "{}",
        serde_json::to_string_pretty(status).unwrap_or_else(|_| status.to_string())
    );

    section(&mut out, "resources");
    for sample in process::resource_samples() {
        let _ = writeln!(
            out,
            "{} rss_mb={} cpu={}",
            sample.name,
            sample.rss_kb / 1024,
            sample.cpu_percent
        );
    }

    let data = paths::data_dir()?;
    tail_section(&mut out, &data.join("myproxy.log.1"), APP_LINES);
    tail_section(&mut out, &paths::app_log_path()?, APP_LINES);
    let core = paths::mihomo_log_path()?;
    tail_section(&mut out, &core.with_extension("log.1"), CORE_LINES);
    tail_section(&mut out, &core, CORE_LINES);
    // The previous node log explains a restart: each start renames it aside.
    let node = data.join("tailscale").join("tailscaled.log");
    tail_section(&mut out, &node.with_extension("log.1"), NODE_LINES);
    tail_section(&mut out, &node, NODE_LINES);

    // Mihomo attributes every relayed connection to the extension, so this
    // is the only place that names the app behind one.
    section(
        &mut out,
        "recent connections seen by the system extension, most recently updated last",
    );
    if flows.is_empty() {
        let _ = writeln!(out, "none reported; this needs the signed app with the system extension on");
    }
    for line in flows {
        let _ = writeln!(out, "{line}");
    }

    section(&mut out, "system extension unified log, last 30 minutes");
    let _ = writeln!(out, "{extension}");
    Ok(out)
}

/// Replaces every URL that has a path or credentials. A bare host such as
/// the control server or the loopback proxy stays, since it identifies no
/// session.
fn redact_urls(line: &str) -> String {
    line.split(' ')
        .map(|word| match word.split_once("://") {
            Some((_, rest))
                if rest.contains('@')
                    || rest
                        .split_once('/')
                        .is_some_and(|(_, path)| path.chars().any(char::is_alphanumeric)) =>
            {
                "<url redacted>"
            }
            _ => word,
        })
        .collect::<Vec<_>>()
        .join(" ")
}

fn section(out: &mut String, title: &str) {
    let _ = writeln!(out, "\n===== {title} =====");
}

fn tail_section(out: &mut String, path: &Path, limit: usize) {
    // The file name only: the full path would put the user name in the report.
    let name = path.file_name().unwrap_or_default().to_string_lossy();
    section(out, &format!("{name} (last {limit} lines)"));
    match log::tail_file(path, limit) {
        Ok(lines) => {
            for line in lines {
                let _ = writeln!(out, "{}", redact_urls(&line));
            }
        }
        Err(error) => {
            let _ = writeln!(out, "unavailable: {error}");
        }
    }
}

#[cfg(target_os = "macos")]
fn extension_log() -> String {
    let mut command = Command::new("/usr/bin/log");
    command.args([
        "show",
        "--last",
        "30m",
        "--style",
        "compact",
        "--predicate",
        "subsystem == \"local.harry.myproxy.network-extension\"",
    ]);
    match process::output_within(&mut command, EXTENSION_LOG_TIMEOUT) {
        Ok(output) => {
            let text = String::from_utf8_lossy(&output);
            let lines: Vec<&str> = text.lines().collect();
            if lines.is_empty() {
                return "no entries; `log show` printed nothing".into();
            }
            let start = lines.len().saturating_sub(EXTENSION_LINES);
            lines[start..].join("\n")
        }
        Err(error) => format!("unavailable: {error}"),
    }
}

#[cfg(not(target_os = "macos"))]
fn extension_log() -> String {
    "not applicable on this platform".into()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn login_links_are_redacted_and_bare_hosts_kept() {
        assert_eq!(
            redact_urls("control: AuthURL is https://login.tailscale.com/a/1a2b3c4d"),
            "control: AuthURL is <url redacted>"
        );
        assert_eq!(
            redact_urls(r#"using proxy "http://user:secret@proxy.example:8080""#),
            "using proxy <url redacted>"
        );
        assert_eq!(
            redact_urls("popBrowser url=https://login.tailscale.com/a/1a2b"),
            "popBrowser <url redacted>"
        );
        assert_eq!(
            redact_urls(r#"using proxy "http://127.0.0.1:7891" for URL: "https://controlplane.tailscale.com/""#),
            r#"using proxy "http://127.0.0.1:7891" for URL: "https://controlplane.tailscale.com/""#
        );
    }

    #[test]
    fn report_has_every_section() {
        let flows = ["tcp process=App destination=example.com:443".to_string()];
        let text =
            render(&serde_json::json!({"operation": "Idle"}), &flows, "extension lines").unwrap();
        for title in ["status", "resources", "myproxy.log", "mihomo.log", "tailscaled.log"] {
            assert!(text.contains(title), "missing {title}");
        }
        assert!(text.contains("\"operation\": \"Idle\""));
        assert!(text.contains("process=App destination=example.com:443"));
        assert!(!text.contains(&paths::data_dir().unwrap().display().to_string()));
        assert!(text.ends_with("extension lines\n"));
    }
}
