//! One text file with what a runtime report needs: status, resource use, and
//! the tail of every log. It leaves out `strategy.json` and `runtime.yaml`,
//! which hold subscription URLs and node credentials.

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

/// Writes the report. `status` is the caller's runtime snapshot as JSON.
pub fn write(path: &Path, status: &serde_json::Value) -> Result<()> {
    let report = render(status, &extension_log())?;
    fs::write(path, report).with_context(|| format!("write {}", path.display()))
}

fn render(status: &serde_json::Value, extension: &str) -> Result<String> {
    let mut out = String::new();
    let _ = writeln!(out, "myproxy diagnostics, version {}", crate::updates::VERSION);
    let _ = writeln!(
        out,
        "This file lists connection destinations and process names. It holds no subscription URL or node credential."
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
    tail_section(&mut out, &paths::mihomo_log_path()?, CORE_LINES);
    tail_section(&mut out, &data.join("tailscale").join("tailscaled.log"), NODE_LINES);

    section(&mut out, "system extension unified log, last 30 minutes");
    let _ = writeln!(out, "{extension}");
    Ok(out)
}

fn section(out: &mut String, title: &str) {
    let _ = writeln!(out, "\n===== {title} =====");
}

fn tail_section(out: &mut String, path: &Path, limit: usize) {
    section(out, &format!("{} (last {limit} lines)", path.display()));
    match log::tail_file(path, limit) {
        Ok(lines) => {
            for line in lines {
                let _ = writeln!(out, "{line}");
            }
        }
        Err(error) => {
            let _ = writeln!(out, "unavailable: {error}");
        }
    }
}

#[cfg(target_os = "macos")]
fn extension_log() -> String {
    let output = Command::new("/usr/bin/log")
        .args([
            "show",
            "--last",
            "30m",
            "--style",
            "compact",
            "--predicate",
            "subsystem == \"local.harry.myproxy.network-extension\"",
        ])
        .output();
    match output {
        Ok(output) => {
            let text = String::from_utf8_lossy(&output.stdout);
            let lines: Vec<&str> = text.lines().collect();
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
    fn report_has_every_section() {
        let text = render(&serde_json::json!({"operation": "Idle"}), "extension lines").unwrap();
        for title in ["status", "resources", "myproxy.log", "mihomo.log", "tailscaled.log"] {
            assert!(text.contains(title), "missing {title}");
        }
        assert!(text.contains("\"operation\": \"Idle\""));
        assert!(text.ends_with("extension lines\n"));
    }
}
