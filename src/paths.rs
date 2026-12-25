use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};

use anyhow::{Context, Result};

fn ensure_dir_cached(cache: &OnceLock<Mutex<Option<PathBuf>>>, dir: &Path) -> Result<()> {
    #[cfg(not(test))]
    {
        let cell = cache.get_or_init(|| Mutex::new(None));
        if let Ok(guard) = cell.lock() {
            if guard.as_deref() == Some(dir) {
                return Ok(());
            }
        }
        fs::create_dir_all(dir).with_context(|| format!("create {}", dir.display()))?;
        if let Ok(mut guard) = cell.lock() {
            *guard = Some(dir.to_path_buf());
        }
        Ok(())
    }
    #[cfg(test)]
    {
        let _ = cache;
        fs::create_dir_all(dir).with_context(|| format!("create {}", dir.display()))?;
        Ok(())
    }
}

pub fn data_dir() -> Result<PathBuf> {
    static CREATED: OnceLock<Mutex<Option<PathBuf>>> = OnceLock::new();
    let dir = match std::env::var_os("MYPROXY_DATA_DIR") {
        Some(path) if !path.is_empty() => PathBuf::from(path),
        // Unit tests take real operation locks and write intent files; they must
        // never touch the running app's state.
        _ if cfg!(test) => {
            std::env::temp_dir().join(format!("myproxy-test-{}", std::process::id()))
        }
        _ => {
            static DEFAULT_DIR: OnceLock<Option<PathBuf>> = OnceLock::new();
            DEFAULT_DIR
                .get_or_init(|| dirs::data_dir().map(|d| d.join("myproxy")))
                .clone()
                .context("no application support directory")?
        }
    };
    ensure_dir_cached(&CREATED, &dir)?;
    Ok(dir)
}

pub fn strategy_path() -> Result<PathBuf> {
    Ok(data_dir()?.join("strategy.json"))
}

pub fn catalog_path() -> Result<PathBuf> {
    Ok(data_dir()?.join("catalog.json"))
}

pub fn runtime_yaml_path() -> Result<PathBuf> {
    Ok(data_dir()?.join("runtime.yaml"))
}

pub fn runtime_state_path() -> Result<PathBuf> {
    Ok(data_dir()?.join("runtime-state.json"))
}

pub fn candidate_yaml_path() -> Result<PathBuf> {
    Ok(data_dir()?.join("runtime.candidate.yaml"))
}

/// Runtime files contain subscription credentials. Never publish a partial or
/// world-readable candidate, and keep the replacement on the same filesystem.
pub fn atomic_write(path: &Path, bytes: &[u8]) -> Result<()> {
    let temporary = path.with_extension(format!("{}.tmp", uuid::Uuid::new_v4()));
    let result = (|| -> Result<()> {
        let mut options = fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut file = options
            .open(&temporary)
            .context("create runtime candidate")?;
        file.write_all(bytes).context("write runtime candidate")?;
        file.sync_all().context("flush runtime candidate")?;
        fs::rename(&temporary, path).context("publish runtime file")?;
        Ok(())
    })();
    if result.is_err() {
        let _ = fs::remove_file(&temporary);
    }
    result
}

pub fn ruleset_dir() -> Result<PathBuf> {
    static CREATED: OnceLock<Mutex<Option<PathBuf>>> = OnceLock::new();
    let dir = data_dir()?.join("ruleset");
    ensure_dir_cached(&CREATED, &dir)?;
    Ok(dir)
}

pub fn pid_path() -> Result<PathBuf> {
    Ok(data_dir()?.join("mihomo.pid"))
}

pub fn wanted_path() -> Result<PathBuf> {
    Ok(data_dir()?.join("core.wanted"))
}

pub fn operation_lock_path() -> Result<PathBuf> {
    Ok(data_dir()?.join("operation.lock"))
}

pub fn mihomo_log_path() -> Result<PathBuf> {
    Ok(data_dir()?.join("mihomo.log"))
}

pub fn app_log_path() -> Result<PathBuf> {
    Ok(data_dir()?.join("myproxy.log"))
}

pub fn onboard_path() -> Result<PathBuf> {
    Ok(data_dir()?.join("onboard.json"))
}

pub fn traffic_db_path() -> Result<PathBuf> {
    Ok(data_dir()?.join("traffic.sqlite3"))
}

/// State directory, LocalAPI socket, pid file, and log of the embedded tailscaled.
pub fn tailscale_dir() -> Result<PathBuf> {
    static CREATED: OnceLock<Mutex<Option<PathBuf>>> = OnceLock::new();
    let dir = data_dir()?.join("tailscale");
    ensure_dir_cached(&CREATED, &dir)?;
    Ok(dir)
}

pub fn bundled_mihomo() -> PathBuf {
    static PATH: OnceLock<PathBuf> = OnceLock::new();
    PATH.get_or_init(|| bundled_binary("mihomo", "resources/mihomo/mihomo"))
        .clone()
}

pub fn bundled_tailscaled() -> PathBuf {
    static PATH: OnceLock<PathBuf> = OnceLock::new();
    PATH.get_or_init(|| bundled_binary("tailscaled", "resources/tailscale/tailscaled"))
        .clone()
}

pub fn bundled_tailscale() -> PathBuf {
    static PATH: OnceLock<PathBuf> = OnceLock::new();
    PATH.get_or_init(|| bundled_binary("tailscale", "resources/tailscale/tailscale"))
        .clone()
}

fn bundled_binary(name: &str, checkout_path: &str) -> PathBuf {
    let exe = std::env::current_exe().unwrap_or_default();
    let exe = fs::canonicalize(&exe).unwrap_or(exe);
    let next_to_exe = exe.parent().map(|p| p.join(name)).unwrap_or_default();
    if next_to_exe.is_file() {
        return next_to_exe;
    }
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join(checkout_path)
}
