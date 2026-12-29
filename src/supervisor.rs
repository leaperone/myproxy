use std::collections::BTreeSet;
use std::fs;
use std::fs::{File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::net::TcpStream;
use std::os::fd::AsRawFd;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicU8, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

use anyhow::{bail, Context, Result};

use crate::catalog::{self, Catalog};
use crate::compile;
use crate::controller;
use crate::log;
use crate::paths;
use crate::process;
use crate::strategy::{InboundMode, Strategy, GLOBAL_GROUP};

const HEALTH_INTERVAL: Duration = Duration::from_secs(2);
const HEALTH_VISIBLE_STEADY_INTERVAL: Duration = Duration::from_secs(3);
const HEALTH_BG_MAX_INTERVAL: Duration = Duration::from_secs(10);
const HEALTH_LITE_STEADY_INTERVAL: Duration = Duration::from_secs(30);
const HEALTH_DISCONNECTED_INTERVAL: Duration = Duration::from_secs(60);
const FAIL_BEFORE_RETRY: u32 = 3;
const RECOVER_INTERVAL: Duration = Duration::from_secs(8);
const MAX_RECOVERIES: u32 = 5;
const MIHOMO_LOG_MAX_BYTES: u64 = 10 * 1024 * 1024;
const EGRESS_PROBE_INTERVAL: Duration = Duration::from_secs(30);
const EGRESS_PROBE_BG_INTERVAL: Duration = Duration::from_secs(120);
const RESOURCE_SAMPLE_INTERVAL: Duration = Duration::from_secs(60);
const RESOURCE_SAMPLE_BG_INTERVAL: Duration = Duration::from_secs(300);
const EXTENSION_STARTUP_TIMEOUT: Duration = Duration::from_secs(120);
const DEFAULT_MIHOMO_GOMEMLIMIT: &str = "384MiB";

static UI_VISIBLE: AtomicBool = AtomicBool::new(false);
static STATE_CHANGE_SEQ: AtomicU64 = AtomicU64::new(0);
static STATE_WAKE_HOOK: OnceLock<Mutex<Option<Arc<dyn Fn() + Send + Sync>>>> = OnceLock::new();
static WATCHED_CORE_PID: std::sync::atomic::AtomicI32 = std::sync::atomic::AtomicI32::new(0);

fn watch_core_pid(pid: i32) {
    if pid <= 1 {
        return;
    }
    if WATCHED_CORE_PID.swap(pid, Ordering::AcqRel) == pid {
        return;
    }
    if !process::watch_pid_exit(pid, move |exited| {
        let _ = WATCHED_CORE_PID.compare_exchange(exited, 0, Ordering::AcqRel, Ordering::Acquire);
        Supervisor::notify_state_changed();
    }) {
        let _ = WATCHED_CORE_PID.compare_exchange(pid, 0, Ordering::AcqRel, Ordering::Acquire);
    }
}

/// Computes the adaptive health-check delay for the pure event-driven Lite Host.
/// Returns `None` when disconnected and idle so the Lite Host sleeps with zero
/// periodic wakeups until a state transition or IPC request arrives. When steady
/// and healthy in background, backs off to `30s` because `kqueue(EVFILT_PROC)`
/// detects actual `mihomo` exits in milliseconds.
pub fn compute_lite_health_delay(
    wanted: bool,
    busy: bool,
    ready: bool,
    consecutive_failures: u32,
    steady_ok_count: u32,
    ui_visible: bool,
) -> Option<Duration> {
    if busy {
        return Some(HEALTH_INTERVAL);
    }
    if !wanted {
        return None;
    }
    if !ready || consecutive_failures > 0 {
        return Some(HEALTH_INTERVAL);
    }
    if ui_visible {
        return Some(HEALTH_VISIBLE_STEADY_INTERVAL);
    }
    let secs = match steady_ok_count {
        0..=1 => 3,
        2..=3 => 6,
        4..=5 => HEALTH_BG_MAX_INTERVAL.as_secs(),
        _ => HEALTH_LITE_STEADY_INTERVAL.as_secs(),
    };
    Some(Duration::from_secs(secs))
}

/// Computes the adaptive health-check delay from current runtime stability and
/// window visibility. Transitions, pending startup, failures, and recoveries
/// always stay on the fast `HEALTH_INTERVAL` (2s) so recovery timing invariants
/// are preserved; steady healthy background operation backs off exponentially
/// to `15s`, and disconnected idle backs off to `60s` (woken immediately by
/// state changes).
pub fn compute_health_delay(
    wanted: bool,
    busy: bool,
    ready: bool,
    consecutive_failures: u32,
    steady_ok_count: u32,
    ui_visible: bool,
) -> Duration {
    if busy {
        return HEALTH_INTERVAL;
    }
    if !wanted {
        return HEALTH_DISCONNECTED_INTERVAL;
    }
    if !ready || consecutive_failures > 0 {
        return HEALTH_INTERVAL;
    }
    if ui_visible {
        return HEALTH_VISIBLE_STEADY_INTERVAL;
    }
    let secs = match steady_ok_count {
        0..=1 => 3,
        2..=3 => 6,
        _ => HEALTH_BG_MAX_INTERVAL.as_secs(),
    };
    Duration::from_secs(secs)
}

#[derive(Debug)]
struct CaptureStopUnconfirmed;

impl std::fmt::Display for CaptureStopUnconfirmed {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("系统接管未关闭，已保留核心以免系统 DNS 被劫持后断网")
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CoreHealth {
    pub wanted: bool,
    pub ready: bool,
    pub note: Option<String>,
    pub proxy_now: String,
    /// Unix milliseconds of the last health observation or state transition.
    #[serde(default)]
    pub last_checked_at: Option<u64>,
    /// Number of consecutive failed probes since the last successful probe.
    #[serde(default)]
    pub consecutive_failures: u32,
    /// Automatic recovery attempts of the current outage; cleared once the core is ready again.
    #[serde(default)]
    pub recoveries: u32,
    /// Most recent probe or recovery error. It can predate the current ready state.
    #[serde(default)]
    pub last_failure: Option<String>,
    /// Unix milliseconds when the most recent automatic recovery started.
    #[serde(default)]
    pub last_recovery_at: Option<u64>,
    /// Result of the last real outbound delay probe through `proxy_now`.
    #[serde(default)]
    pub egress_ok: Option<bool>,
    #[serde(default)]
    pub egress_delay_ms: Option<u32>,
    #[serde(default)]
    pub egress_checked_at: Option<u64>,
    #[serde(default)]
    pub egress_error: Option<String>,
}

impl CoreHealth {
    fn idle() -> Self {
        Self {
            wanted: false,
            ready: false,
            note: None,
            proxy_now: String::new(),
            last_checked_at: None,
            consecutive_failures: 0,
            recoveries: 0,
            last_failure: None,
            last_recovery_at: None,
            egress_ok: None,
            egress_delay_ms: None,
            egress_checked_at: None,
            egress_error: None,
        }
    }

    pub(crate) fn ready(proxy_now: impl Into<String>) -> Self {
        let proxy_now = proxy_now.into();
        Self {
            wanted: true,
            ready: true,
            note: (proxy_now == "REJECT")
                .then(|| "核心已就绪；当前节点组为空，代理出口不可用".into()),
            proxy_now,
            last_checked_at: Some(now_millis()),
            consecutive_failures: 0,
            recoveries: 0,
            last_failure: None,
            last_recovery_at: None,
            egress_ok: None,
            egress_delay_ms: None,
            egress_checked_at: None,
            egress_error: None,
        }
    }

    fn failing(note: &str) -> Self {
        Self {
            wanted: true,
            ready: false,
            note: Some(note.into()),
            proxy_now: String::new(),
            last_checked_at: Some(now_millis()),
            consecutive_failures: 0,
            recoveries: 0,
            last_failure: Some(note.into()),
            last_recovery_at: None,
            egress_ok: None,
            egress_delay_ms: None,
            egress_checked_at: None,
            egress_error: None,
        }
    }
}

impl Default for CoreHealth {
    fn default() -> Self {
        Self::idle()
    }
}

struct HealthWatch {
    last_check: Option<Instant>,
    last_recover: Option<Instant>,
    last: CoreHealth,
    fails: u32,
    steady_ok_count: u32,
    recoveries: u32,
    recovery_generation: Option<u64>,
    recovery_committed: bool,
    pending_since: Option<Instant>,
    released: Option<String>,
    last_recovery_at: Option<u64>,
    last_failure: Option<String>,
    last_egress_check: Option<Instant>,
    last_resource_sample: Option<Instant>,
    egress_ok: Option<bool>,
    egress_delay_ms: Option<u32>,
    egress_checked_at: Option<u64>,
    egress_error: Option<String>,
    system_proxy_error: Option<String>,
}

impl Default for HealthWatch {
    fn default() -> Self {
        Self {
            last_check: None,
            last_recover: None,
            last: CoreHealth::idle(),
            fails: 0,
            steady_ok_count: 0,
            recoveries: 0,
            recovery_generation: None,
            recovery_committed: false,
            pending_since: None,
            released: None,
            last_recovery_at: None,
            last_failure: None,
            last_egress_check: None,
            last_resource_sample: None,
            egress_ok: None,
            egress_delay_ms: None,
            egress_checked_at: None,
            egress_error: None,
            system_proxy_error: None,
        }
    }
}

impl HealthWatch {
    fn recovery_submitted(&mut self, activation_generation: u64, now: Instant) {
        self.recovery_generation = Some(activation_generation);
        self.recovery_committed = true;
        self.pending_since = Some(now);
    }

    fn observe_runtime(
        &mut self,
        runtime: &RuntimeConfig,
        probe: Result<CoreHealth>,
        extension: Option<&crate::network_extension::RuntimeStatus>,
        now: Instant,
    ) -> Result<CoreHealth> {
        if self
            .recovery_generation
            .is_some_and(|generation| generation != runtime.activation_generation)
        {
            *self = Self::default();
        }
        self.last_check = Some(now);
        let health = probe?;
        // A retained core cannot complete a failed startup or snapshot commit.
        if self.recoveries > 0 && !self.recovery_committed {
            bail!("上次运行恢复未完成");
        }
        if health.ready {
            self.fails = 0;
            self.steady_ok_count = self.steady_ok_count.saturating_add(1);
            self.recoveries = 0;
            self.recovery_generation = None;
            self.recovery_committed = false;
            self.pending_since = None;
        } else if extension.is_some_and(|status| {
            status.observed
                && matches!(
                    status.phase,
                    crate::network_extension::Phase::WaitingApproval
                        | crate::network_extension::Phase::RequiresReboot
                )
        }) {
            self.fails = 0;
            self.steady_ok_count = 0;
            self.pending_since = None;
        } else {
            self.steady_ok_count = 0;
            let since = *self.pending_since.get_or_insert(now);
            if now.duration_since(since) >= EXTENSION_STARTUP_TIMEOUT {
                bail!(
                    "等待系统接管和 DNS 就绪超时；{}",
                    health.note.as_deref().unwrap_or("运行状态未知")
                );
            }
            self.fails = 0;
        }
        self.last = health.clone();
        Ok(health)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuntimeIdentity {
    pub generation: u64,
    pub mixed_port: u16,
    #[serde(default)]
    pub mixed_lan: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[repr(u8)]
pub enum OperationState {
    Idle,
    Connecting,
    Connected,
    Applying,
    Disconnecting,
    Error,
}

impl OperationState {
    pub fn is_busy(self) -> bool {
        matches!(
            self,
            Self::Connecting | Self::Applying | Self::Disconnecting
        )
    }
}

#[derive(Clone, Serialize, Deserialize)]
struct RuntimeConfig {
    strategy: Strategy,
    catalog: Catalog,
    yaml: String,
    #[serde(default)]
    extension_request: Option<crate::network_extension::EnableRequest>,
    generation: u64,
    #[serde(default)]
    activation_generation: u64,
}

#[derive(Clone, PartialEq, Eq)]
struct RuntimeFileStamp {
    path: PathBuf,
    len: u64,
    modified: Option<std::time::SystemTime>,
    #[cfg(unix)]
    ino: u64,
}

impl RuntimeFileStamp {
    fn of(path: &Path) -> std::io::Result<Option<Self>> {
        let meta = match fs::metadata(path) {
            Ok(meta) => meta,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(err) => return Err(err),
        };
        #[cfg(unix)]
        let ino = {
            use std::os::unix::fs::MetadataExt;
            meta.ino()
        };
        Ok(Some(Self {
            path: path.to_path_buf(),
            len: meta.len(),
            modified: meta.modified().ok(),
            #[cfg(unix)]
            ino,
        }))
    }
}

struct CachedRuntimeConfig {
    stamp: RuntimeFileStamp,
    config: Arc<RuntimeConfig>,
}

static RUNTIME_CONFIG_CACHE: OnceLock<Mutex<Option<CachedRuntimeConfig>>> = OnceLock::new();

impl RuntimeConfig {
    fn load_shared() -> Result<Option<Arc<Self>>> {
        let path = paths::runtime_state_path()?;
        let Some(stamp) = RuntimeFileStamp::of(&path).context("read last applied runtime")? else {
            if let Ok(mut guard) = RUNTIME_CONFIG_CACHE
                .get_or_init(|| Mutex::new(None))
                .lock()
            {
                *guard = None;
            }
            return Ok(None);
        };
        let cache = RUNTIME_CONFIG_CACHE.get_or_init(|| Mutex::new(None));
        if let Ok(guard) = cache.lock() {
            if let Some(cached) = guard.as_ref() {
                if cached.stamp == stamp {
                    return Ok(Some(Arc::clone(&cached.config)));
                }
            }
        }
        let bytes = match fs::read(&path) {
            Ok(bytes) => bytes,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(err) => return Err(err).context("read last applied runtime"),
        };
        let parsed: Self = serde_json::from_slice(&bytes).context("read last applied runtime")?;
        let arc = Arc::new(parsed);
        if let Ok(mut guard) = cache.lock() {
            *guard = Some(CachedRuntimeConfig {
                stamp,
                config: Arc::clone(&arc),
            });
        }
        Ok(Some(arc))
    }

    fn load() -> Result<Option<Self>> {
        Ok(Self::load_shared()?.map(|arc| (*arc).clone()))
    }

    fn validate_extension_snapshot(&self) -> Result<()> {
        if self.strategy.system_extension && self.extension_request.is_none() {
            bail!("运行快照缺少系统接管凭据，请先断开再连接以建立完整快照");
        }
        Ok(())
    }

    fn save(&self) -> Result<()> {
        let path = paths::runtime_state_path()?;
        paths::atomic_write(&path, &serde_json::to_vec(self)?)?;
        if let Ok(mut guard) = RUNTIME_CONFIG_CACHE
            .get_or_init(|| Mutex::new(None))
            .lock()
        {
            *guard = RuntimeFileStamp::of(&path)
                .ok()
                .flatten()
                .map(|stamp| CachedRuntimeConfig {
                    stamp,
                    config: Arc::new(self.clone()),
                });
        }
        Ok(())
    }

    fn identity(&self) -> RuntimeIdentity {
        RuntimeIdentity {
            generation: self.generation,
            mixed_port: self.strategy.mixed_port,
            mixed_lan: self.strategy.mixed_lan,
        }
    }
}

pub struct Supervisor {
    child: Mutex<Option<Child>>,
    running_tun: Mutex<bool>,
    running_se: Mutex<bool>,
    running_mixed_port: Mutex<Option<u16>>,
    update_proxy_hook: Mutex<Option<fn(Option<u16>)>>,
    health: Mutex<HealthWatch>,
}

// The shutdown flag remains set so queued operations cannot restart the core.
static OPERATION: Mutex<bool> = Mutex::new(false);
static OPERATION_STATE: AtomicU8 = AtomicU8::new(OperationState::Idle as u8);
const OPERATION_LOCK_TIMEOUT: Duration = Duration::from_secs(5);

struct OperationGuard {
    _state: std::sync::MutexGuard<'static, bool>,
    file: File,
}

impl OperationGuard {
    fn show(&mut self, state: OperationState) -> Result<()> {
        self.file.set_len(0)?;
        self.file.seek(SeekFrom::Start(0))?;
        self.file.write_all(&serde_json::to_vec(&state)?)?;
        OPERATION_STATE.store(state as u8, Ordering::Release);
        Supervisor::notify_state_changed();
        Ok(())
    }
}

impl Drop for OperationGuard {
    fn drop(&mut self) {
        if OPERATION_STATE.load(Ordering::Acquire) != OperationState::Error as u8 {
            OPERATION_STATE.store(OperationState::Idle as u8, Ordering::Release);
        }
        unsafe {
            libc::flock(self.file.as_raw_fd(), libc::LOCK_UN);
        }
        Supervisor::notify_state_changed();
    }
}

fn acquire_operation() -> Result<OperationGuard> {
    acquire_operation_with_timeout(OPERATION_LOCK_TIMEOUT)
}

fn acquire_operation_with_timeout(timeout: Duration) -> Result<OperationGuard> {
    let deadline = Instant::now() + timeout;
    let state = loop {
        match OPERATION.try_lock() {
            Ok(state) => break state,
            // A panic inside an earlier operation must not block every later
            // connect or disconnect until restart.
            Err(std::sync::TryLockError::Poisoned(poisoned)) => {
                OPERATION.clear_poison();
                break poisoned.into_inner();
            }
            Err(_) if Instant::now() < deadline => std::thread::sleep(Duration::from_millis(50)),
            Err(_) => bail!("另一个核心操作正在进行中，请稍后重试"),
        }
    };
    let file = OpenOptions::new()
        .create(true)
        .read(true)
        .write(true)
        .open(paths::operation_lock_path()?)
        .context("open operation lock")?;
    loop {
        if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } == 0 {
            return Ok(OperationGuard {
                _state: state,
                file,
            });
        }
        if Instant::now() >= deadline {
            bail!("另一个核心操作正在进行中，请稍后重试");
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}

fn operation_in_progress() -> Option<OperationState> {
    let local = OPERATION_STATE.load(Ordering::Acquire);
    for state in [
        OperationState::Connecting,
        OperationState::Applying,
        OperationState::Disconnecting,
    ] {
        if local == state as u8 {
            return Some(state);
        }
    }
    // flock is also held by myproxyctl. Reading its small status file lets the
    // GUI disable controls without introducing a second command queue.
    let mut file = OpenOptions::new()
        .read(true)
        .open(paths::operation_lock_path().ok()?)
        .ok()?;
    if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_SH | libc::LOCK_NB) } == 0 {
        unsafe {
            libc::flock(file.as_raw_fd(), libc::LOCK_UN);
        }
        return None;
    }
    let mut bytes = Vec::new();
    let _ = file.read_to_end(&mut bytes);
    Some(serde_json::from_slice(&bytes).unwrap_or(OperationState::Applying))
}

impl Default for Supervisor {
    fn default() -> Self {
        Self {
            child: Mutex::new(None),
            running_tun: Mutex::new(false),
            running_se: Mutex::new(false),
            running_mixed_port: Mutex::new(None),
            update_proxy_hook: Mutex::new(None),
            health: Mutex::new(HealthWatch::default()),
        }
    }
}

impl Supervisor {
    pub fn shared() -> Arc<Self> {
        static INSTANCE: OnceLock<Arc<Supervisor>> = OnceLock::new();
        INSTANCE.get_or_init(|| Arc::new(Self::default())).clone()
    }

    pub fn set_update_proxy_hook(&self, hook: fn(Option<u16>)) {
        *self.update_proxy_hook.lock().expect("update proxy hook") = Some(hook);
    }

    pub fn update_download_port(&self) -> Option<u16> {
        if !self.is_running() {
            return None;
        }
        RuntimeConfig::load_shared()
            .ok()
            .flatten()
            .map(|runtime| runtime.strategy.mixed_port)
            .or(*self.running_mixed_port.lock().expect("supervisor lock"))
    }

    fn remember_mixed_port(&self, port: Option<u16>) {
        *self.running_mixed_port.lock().expect("supervisor lock") = port;
        if let Some(hook) = *self.update_proxy_hook.lock().expect("update proxy hook") {
            hook(port);
        }
    }

    fn owned_child_alive(&self) -> bool {
        let mut slot = self.child.lock().expect("supervisor lock");
        if let Some(child) = slot.as_mut() {
            if matches!(child.try_wait(), Ok(None)) {
                return true;
            }
            let pid = child.id();
            *slot = None;
            if let Ok(path) = paths::pid_path() {
                if fs::read_to_string(&path)
                    .map(|value| value.trim() == pid.to_string())
                    .unwrap_or(false)
                {
                    let _ = fs::remove_file(path);
                }
            }
        }
        false
    }

    pub fn runtime_identity(&self) -> Option<RuntimeIdentity> {
        if self.is_busy() {
            return None;
        }
        let owned = self.owned_child_alive();
        if !owned && !pid_file_alive(None) {
            return None;
        }
        let runtime = RuntimeConfig::load_shared().ok().flatten()?;
        if owned {
            let expected_port = *self.running_mixed_port.lock().expect("supervisor lock");
            if expected_port != Some(runtime.strategy.mixed_port) {
                return None;
            }
        } else if !pid_file_alive(Some(runtime.strategy.mixed_port)) {
            return None;
        }
        Some(runtime.identity())
    }

    pub fn applied_strategy(&self) -> Option<Strategy> {
        RuntimeConfig::load_shared()
            .ok()
            .flatten()
            .map(|runtime| runtime.strategy.clone())
    }

    /// Reads only the applied `system_extension` flag without cloning `Strategy`.
    pub fn applied_system_extension(&self) -> bool {
        RuntimeConfig::load_shared()
            .ok()
            .flatten()
            .is_some_and(|runtime| runtime.strategy.system_extension)
    }

    /// Updates whether the desktop window is currently visible/active and wakes
    /// the background scheduler when visibility resumes.
    pub fn set_ui_visible(visible: bool) {
        let prev = UI_VISIBLE.swap(visible, Ordering::AcqRel);
        if visible && !prev {
            Self::notify_state_changed();
        }
    }

    pub fn is_ui_visible() -> bool {
        UI_VISIBLE.load(Ordering::Acquire)
    }

    pub fn state_change_seq() -> u64 {
        STATE_CHANGE_SEQ.load(Ordering::Acquire)
    }

    /// Registers a host-level callback (used by the event-driven tray loop)
    /// to wake immediately whenever core state or visibility changes.
    pub fn set_state_wake_hook(hook: Arc<dyn Fn() + Send + Sync>) {
        if let Ok(mut slot) = STATE_WAKE_HOOK.get_or_init(|| Mutex::new(None)).lock() {
            *slot = Some(hook);
        }
    }

    pub fn notify_state_changed() {
        STATE_CHANGE_SEQ.fetch_add(1, Ordering::Release);
        let hook = STATE_WAKE_HOOK
            .get_or_init(|| Mutex::new(None))
            .lock()
            .ok()
            .and_then(|slot| slot.clone());
        if let Some(hook) = hook {
            hook();
        }
    }

    /// Adaptive delay until the next background health observation.
    pub fn next_health_delay(&self) -> Duration {
        let busy = Self::local_operation_in_progress();
        let wanted = is_wanted();
        let ui_visible = Self::is_ui_visible();
        let watch = self.health.lock().expect("supervisor health lock");
        compute_health_delay(
            wanted,
            busy,
            watch.last.ready,
            watch.fails,
            watch.steady_ok_count,
            ui_visible,
        )
    }

    /// Adaptive delay for the pure event-driven Lite Host (`None` = sleep until woken).
    pub fn next_lite_health_delay(&self) -> Option<Duration> {
        let busy = Self::local_operation_in_progress() || self.is_busy();
        let wanted = is_wanted();
        let ui_visible = Self::is_ui_visible();
        let watch = self.health.lock().expect("supervisor health lock");
        compute_lite_health_delay(
            wanted,
            busy,
            watch.last.ready,
            watch.fails,
            watch.steady_ok_count,
            ui_visible,
        )
    }

    /// Lock-free check of *this* process's active operation state, if any.
    /// Does not touch `operation.lock` on disk.
    pub fn local_operation_state() -> Option<OperationState> {
        let local = OPERATION_STATE.load(Ordering::Acquire);
        if local == OperationState::Connecting as u8 {
            Some(OperationState::Connecting)
        } else if local == OperationState::Applying as u8 {
            Some(OperationState::Applying)
        } else if local == OperationState::Disconnecting as u8 {
            Some(OperationState::Disconnecting)
        } else {
            None
        }
    }

    /// Lock-free check of whether *this* process is executing a core operation.
    /// Does not touch `operation.lock` on disk.
    pub fn local_operation_in_progress() -> bool {
        Self::local_operation_state().is_some()
    }

    pub fn operation_state(&self) -> OperationState {
        if let Some(state) = operation_in_progress() {
            return state;
        }
        if OPERATION_STATE.load(Ordering::Acquire) == OperationState::Error as u8 {
            return OperationState::Error;
        }
        if self.is_running() {
            OperationState::Connected
        } else {
            OperationState::Idle
        }
    }

    pub fn is_busy(&self) -> bool {
        operation_in_progress().is_some()
    }

    pub fn adopt_running(&self, _tun: bool, _system_extension: bool, _mixed_port: u16) {
        let Ok(Some(runtime)) = RuntimeConfig::load() else {
            return;
        };
        if pid_file_alive(Some(runtime.strategy.mixed_port)) {
            if let Some(pid) = read_pid_file() {
                watch_core_pid(pid);
            }
            *self.running_tun.lock().expect("supervisor lock") = runtime.strategy.tun;
            *self.running_se.lock().expect("supervisor lock") = runtime.strategy.system_extension;
            self.remember_mixed_port(Some(runtime.strategy.mixed_port));
            if runtime.strategy.tailscale {
                crate::tailscale::adopt(runtime.strategy.mixed_port);
            }
        }
    }

    pub fn sync_wanted_on_launch(&self) {
        // A disable request may be waiting for another process's operation.
        // Never overwrite that request while adopting its still-running core.
        if !self.is_running() && !self.is_busy() {
            let _ = set_wanted(false);
            self.reset_health();
            crate::tailscale::stop();
        }
    }

    pub fn wanted(&self) -> bool {
        is_wanted()
    }

    pub fn last_health(&self) -> CoreHealth {
        let watch = self.health.lock().expect("supervisor health lock");
        if !is_wanted() {
            return CoreHealth {
                note: watch.released.clone(),
                ..CoreHealth::idle()
            };
        }
        let mut health = watch.last.clone();
        health.wanted = true;
        health.consecutive_failures = watch.fails;
        health.recoveries = watch.recoveries;
        health.last_recovery_at = watch.last_recovery_at;
        if health.last_failure.is_none() {
            health.last_failure = watch.last_failure.clone();
        }
        health.egress_ok = watch.egress_ok;
        health.egress_delay_ms = watch.egress_delay_ms;
        health.egress_checked_at = watch.egress_checked_at;
        health.egress_error = watch.egress_error.clone();
        if let Some(error) = &watch.system_proxy_error {
            health.note = Some(match health.note.take() {
                Some(note) => format!("{note}；{error}"),
                None => error.clone(),
            });
        }
        health
    }

    pub fn connect(&self, strategy: &Strategy) -> Result<()> {
        let cancellation = cancellation_revision()?;
        let mut operation = acquire_operation()?;
        if *operation._state {
            bail!("application is shutting down");
        }
        operation.show(OperationState::Connecting)?;
        let result = (|| {
            strategy.validate()?;
            let candidate = self.prepare(strategy, false)?;
            if cancellation_revision()? != cancellation {
                bail!("连接操作已取消");
            }
            set_wanted(true)?;
            if cancellation_revision()? != cancellation {
                set_wanted(false)?;
                bail!("连接操作已取消");
            }
            self.reset_health();
            // A new session reports only its own sync result.
            self.health.lock().expect("supervisor health lock").system_proxy_error = None;
            self.activate(candidate, true)
        })();
        let result = self.finish_cancelled(result);
        self.record_result(&result);
        result
    }

    pub fn apply(&self, strategy: &Strategy) -> Result<Catalog> {
        self.apply_inner(strategy, true)
    }
    pub fn apply_cached(&self, strategy: &Strategy) -> Result<Catalog> {
        self.apply_inner(strategy, false)
    }

    fn apply_inner(&self, strategy: &Strategy, refresh: bool) -> Result<Catalog> {
        let mut operation = acquire_operation()?;
        if *operation._state {
            bail!("application is shutting down");
        }
        operation.show(OperationState::Applying)?;
        let result = (|| {
            strategy.validate()?;
            let candidate = self.prepare(strategy, refresh)?;
            let catalog = candidate.catalog.clone();
            self.activate(candidate, is_wanted())?;
            Ok(catalog)
        })();
        let result = self.finish_cancelled(result);
        self.record_result(&result);
        result
    }

    fn prepare(&self, strategy: &Strategy, refresh: bool) -> Result<RuntimeConfig> {
        let catalog = if refresh {
            catalog::refresh(strategy, self.update_download_port())?
        } else {
            match Catalog::load() {
                Ok(cached) if cached.matches_strategy(strategy) => cached,
                _ => catalog::refresh(strategy, self.update_download_port())?,
            }
        };
        if refresh
            && strategy.system_extension
            && strategy
                .rule_sets
                .iter()
                .any(|set| crate::gfw::gfw_group(&set.via).is_some())
        {
            crate::gfw::refresh_domains()?;
        }
        let (extension_request, yaml) = crate::network_extension::validate_candidate(strategy, |request| {
            if let Some(request) = request {
                crate::network_extension::prepare_request(request)?;
            }
            let yaml = compile::compile_with_inbound_plan(strategy, &catalog, request)?;
            let path = paths::candidate_yaml_path()?;
            paths::atomic_write(&path, yaml.as_bytes())?;
            let validation = validate_runtime_config(&path);
            let _ = fs::remove_file(&path);
            validation?;
            if strategy.tun {
                ensure_tun_privileges(&paths::bundled_mihomo())?;
            }
            Ok(yaml)
        })?;
        Ok(RuntimeConfig {
            strategy: strategy.clone(),
            catalog,
            yaml,
            extension_request,
            generation: next_generation(0),
            activation_generation: 0,
        })
    }

    fn activate(&self, mut candidate: RuntimeConfig, should_run: bool) -> Result<()> {
        let previous = RuntimeConfig::load()?;
        let previous_yaml = fs::read(paths::runtime_yaml_path()?).ok();
        let spawned_here = self.spawned_core_alive();
        let running = spawned_here || pid_file_alive(None);
        if running && previous.is_none() {
            bail!("当前核心没有已验证的运行快照；请先断开，再连接，以建立可回退配置");
        }
        if running {
            if let Some(previous) = &previous {
                previous.validate_extension_snapshot()?;
            }
        }
        if should_run && !is_wanted() {
            bail!("连接操作已取消");
        }
        candidate.generation = next_generation(previous.as_ref().map_or(0, |old| old.generation));
        paths::atomic_write(&paths::runtime_yaml_path()?, candidate.yaml.as_bytes())?;
        let mut core_changed = false;
        let result = (|| -> Result<()> {
            let health = if should_run {
                let reconnect = previous.as_ref().map_or(true, |old| {
                    must_respawn_core(
                        spawned_here,
                        running,
                        old.strategy.tun,
                        old.strategy.system_extension,
                        Some(old.strategy.mixed_port),
                        &candidate.strategy,
                    )
                });
                if reconnect {
                    self.disconnect_inner(None)?;
                    core_changed = true;
                    Some(self.start_runtime(&mut candidate)?)
                } else {
                    core_changed = true;
                    controller::reload(candidate.strategy.mixed_port)?;
                    Some(self.finish_runtime(&mut candidate)?)
                }
            } else {
                if running {
                    bail!("断开操作已请求，请等待核心停止后再应用");
                }
                None
            };
            if should_run && !is_wanted() {
                bail!("连接操作已取消");
            }
            candidate.activation_generation = candidate.generation;
            candidate.save()?;
            if !should_run {
                crate::network_extension::prune_listener_ports(None);
            }
            if let Some(health) = health {
                self.reset_health();
                self.store_health(health);
            }
            if should_run {
                self.sync_system_proxy(&candidate.strategy);
            }
            Ok(())
        })();
        if let Err(error) = result {
            // A failed DNS/capture stop has not replaced the running core.
            // Restore the file without immediately retrying the same stop in
            // rollback; its system preference request may still be pending.
            if !core_changed {
                match previous_yaml {
                    Some(bytes) => paths::atomic_write(&paths::runtime_yaml_path()?, &bytes)?,
                    None => {
                        let _ = fs::remove_file(paths::runtime_yaml_path()?);
                    }
                }
                return Err(error).context("新配置未应用；核心未替换，请检查系统接管和 DNS 状态");
            }
            // Restore exactly what was applied, never the newly saved draft or
            // the refresh cache, which may already contain different nodes.
            let rollback = (|| -> Result<()> {
                if let Some(mut previous) = previous {
                    paths::atomic_write(&paths::runtime_yaml_path()?, previous.yaml.as_bytes())?;
                    if running && is_wanted() {
                        self.disconnect_inner(None)?;
                        let health = self.start_runtime(&mut previous)?;
                        previous.generation = next_generation(candidate.generation);
                        previous.activation_generation = previous.generation;
                        previous.save()?;
                        self.reset_health();
                        self.store_health(health);
                    } else if should_run {
                        self.disconnect_inner(None)?;
                    }
                } else {
                    self.disconnect_inner(None)?;
                    match previous_yaml {
                        Some(bytes) => paths::atomic_write(&paths::runtime_yaml_path()?, &bytes)?,
                        None => {
                            let _ = fs::remove_file(paths::runtime_yaml_path()?);
                        }
                    }
                    set_wanted(false)?;
                }
                Ok(())
            })();
            return match rollback {
                Ok(()) => Err(error).context("新配置未应用；已保留上次有效配置"),
                Err(rollback) => Err(rollback)
                    .context(format!("新配置未应用，回退也失败；原始错误：{error:#}")),
            };
        }
        Ok(())
    }

    fn spawned_core_alive(&self) -> bool {
        let mut slot = self.child.lock().expect("supervisor lock");
        if let Some(child) = slot.as_mut() {
            if matches!(child.try_wait(), Ok(None)) {
                return true;
            }
            *slot = None;
        }
        false
    }

    fn start_runtime(&self, runtime: &mut RuntimeConfig) -> Result<CoreHealth> {
        runtime.validate_extension_snapshot()?;
        let strategy = &runtime.strategy;
        if !is_wanted() {
            bail!("连接操作已取消");
        }
        reclaim_owned_mihomo(Some(strategy.mixed_port), None)?;
        wait_for_owned_ports_free(strategy.mixed_port);
        let bin = paths::bundled_mihomo();
        let mut log_file = open_mihomo_log(runtime.generation)?;
        writeln!(
            log_file,
            "\n===== myproxy runtime generation={} mixed_port={} =====",
            runtime.generation, strategy.mixed_port
        )?;
        log_file.flush().context("flush mihomo.log")?;
        let mut child = mihomo_command(&bin)?
            .arg("-f")
            .arg(paths::runtime_yaml_path()?)
            .stdin(Stdio::null())
            .stdout(Stdio::from(log_file.try_clone()?))
            .stderr(Stdio::from(log_file))
            .spawn()
            .context("spawn mihomo")?;
        let child_pid = child.id() as i32;
        if let Err(error) = paths::atomic_write(&paths::pid_path()?, child_pid.to_string().as_bytes())
        {
            let _ = child.kill();
            let _ = child.wait();
            return Err(error);
        }
        *self.child.lock().expect("supervisor lock") = Some(child);
        watch_core_pid(child_pid);
        *self.running_tun.lock().expect("supervisor lock") = strategy.tun;
        *self.running_se.lock().expect("supervisor lock") = strategy.system_extension;
        self.remember_mixed_port(Some(strategy.mixed_port));
        let needs_dns = strategy.tun || strategy.system_extension;
        let deadline = Instant::now() + Duration::from_secs(if strategy.tun { 8 } else { 3 });
        loop {
            if !is_wanted() {
                bail!("连接操作已取消");
            }
            if !self.is_running() {
                bail!("mihomo 在启动时退出，请检查内核日志");
            }
            if pid_owns_tcp_listen(child_pid, strategy.mixed_port)
                && controller::ready(strategy.mixed_port).is_ok()
                && (!needs_dns || pid_owns_dns(child_pid))
            {
                break;
            }
            if Instant::now() >= deadline {
                bail!("Mihomo 监听或控制器未就绪，请检查端口占用及内核日志");
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        self.finish_runtime(runtime)
    }

    fn finish_runtime(&self, runtime: &mut RuntimeConfig) -> Result<CoreHealth> {
        runtime.validate_extension_snapshot()?;
        let strategy = &mut runtime.strategy;
        if !is_wanted() {
            bail!("连接操作已取消");
        }
        // Mihomo persists SelectAble state for fallback/url-test groups too.
        // Clear that state after every reload so a stale pin from an older
        // runtime cannot hold a dead node in front of the health checker.
        for group in strategy
            .groups
            .iter()
            .filter(|group| matches!(group.kind.as_str(), "fallback" | "url-test"))
        {
            controller::clear_auto_selection(strategy.mixed_port, &group.name)?;
        }
        let (notes, groups) =
            controller::restore_selections_with_groups(strategy.mixed_port, strategy)?;
        for saved in strategy
            .groups
            .iter_mut()
            .filter(|group| group.kind == "select")
        {
            if let Some(live) = groups.iter().find(|live| live.name == saved.name) {
                saved.selected = if live.now == "REJECT" {
                    String::new()
                } else {
                    live.now.clone()
                };
            }
        }
        if !strategy.global_selected.is_empty()
            || strategy.mixed_mode == InboundMode::Global
            || (strategy.system_extension && strategy.extension_mode == InboundMode::Global)
        {
            strategy.global_selected = groups
                .iter()
                .find(|live| live.name == GLOBAL_GROUP)
                .context("GLOBAL disappeared after restoring selections")?
                .now
                .clone();
        }
        let now = self.probe_strategy(strategy)?;
        let extension = if strategy.system_extension {
            let request = runtime
                .extension_request
                .as_ref()
                .context("missing applied Network Extension request")?;
            crate::network_extension::enable_request_async(request)?;
            Some(crate::network_extension::status())
        } else {
            None
        };
        if !is_wanted() {
            bail!("连接操作已取消");
        }
        // A node failure shows in its own status and never fails the core.
        if runtime.strategy.tailscale {
            crate::tailscale::start(runtime.strategy.mixed_port);
        } else {
            crate::tailscale::stop();
        }
        let mut health = runtime_health(runtime, now, extension.as_ref())
            .unwrap_or_else(|error| CoreHealth::failing(&format!("{error:#}")));
        if !notes.is_empty() {
            let notes = notes.join("；");
            health.note = Some(match health.note {
                Some(note) => format!("{note}；{notes}"),
                None => notes,
            });
        }
        Ok(health)
    }

    pub fn disconnect(&self) -> Result<()> {
        cancel_pending_connect()?;
        set_wanted(false)?;
        self.reset_health();
        let mut operation = acquire_operation()?;
        operation.show(OperationState::Disconnecting)?;
        let result = self.disconnect_inner(None);
        // Internal reconnects may still roll back to the previous listener assignments.
        if result.is_ok() {
            crate::network_extension::prune_listener_ports(None);
        }
        self.record_result(&result);
        result
    }

    pub fn shutdown(&self) -> Result<()> {
        cancel_pending_connect()?;
        set_wanted(false)?;
        self.reset_health();
        let mut operation = acquire_operation()?;
        operation.show(OperationState::Disconnecting)?;
        *operation._state = true;
        let result = self
            .disconnect_inner(None)
            .and_then(|()| crate::network_extension::wait_disabled(Duration::from_secs(30)));
        if result.is_err() {
            *operation._state = false;
        }
        self.record_result(&result);
        result
    }

    /// Runs after any health reset so the failure stays visible in `last_health`.
    fn sync_system_proxy(&self, strategy: &Strategy) {
        let error = crate::system_proxy::sync(strategy.system_proxy, strategy.mixed_port)
            .err()
            .map(|err| {
                log::warn("system-proxy", format!("sync failed: {err:#}"));
                format!("系统代理设置未生效：{err:#}")
            });
        self.health.lock().expect("supervisor health lock").system_proxy_error = error;
    }

    fn disconnect_inner(&self, mixed_port: Option<u16>) -> Result<()> {
        let proxy_note = crate::system_proxy::restore().err().map(|err| {
            log::warn("system-proxy", format!("restore failed: {err:#}"));
            format!("系统代理未能恢复，请在系统设置中关闭网页代理和 SOCKS 代理：{err:#}")
        });
        if proxy_note.is_none() {
            self.health.lock().expect("supervisor health lock").system_proxy_error = None;
        }
        crate::network_extension::disable_async()
            .and_then(|()| crate::network_extension::wait_disabled(Duration::from_secs(30)))
            .context(CaptureStopUnconfirmed)?;
        let port = mixed_port
            .or(*self.running_mixed_port.lock().expect("supervisor lock"))
            .or_else(|| {
                RuntimeConfig::load()
                    .ok()
                    .flatten()
                    .map(|runtime| runtime.strategy.mixed_port)
            });
        let child = self.child.lock().expect("supervisor lock").take();
        let child_pid = child.as_ref().map(|child| child.id() as i32);
        if let Some(mut child) = child {
            let _ = child.kill();
            let _ = child.wait();
        }
        let reclaimed = reclaim_owned_mihomo(port, child_pid);
        crate::tailscale::stop();
        // A surviving leftover keeps the pid file so the next attempt still finds it.
        if reclaimed.is_ok() {
            if let Ok(path) = paths::pid_path() {
                let _ = fs::remove_file(path);
            }
        }
        *self.running_tun.lock().expect("supervisor lock") = false;
        *self.running_se.lock().expect("supervisor lock") = false;
        self.remember_mixed_port(None);
        crate::network_extension::clear_activity_port_cache();
        if let Ok(mut guard) = RUNTIME_CONFIG_CACHE
            .get_or_init(|| Mutex::new(None))
            .lock()
        {
            *guard = None;
        }
        if let Some(note) = proxy_note {
            self.health.lock().expect("supervisor health lock").released = Some(note);
        }
        Self::notify_state_changed();
        let stopped = reclaimed?;
        if stopped || child_pid.is_some() {
            log::info("supervisor", "disconnect");
        }
        Ok(())
    }

    pub fn is_running(&self) -> bool {
        if self.owned_child_alive() {
            return true;
        }
        // A CLI reload/restart can change the real port while this object lives.
        pid_file_alive(None)
    }

    fn current_for_control(&self, identity: RuntimeIdentity) -> Result<RuntimeConfig> {
        if !is_wanted() || !self.is_running() {
            bail!("核心已断开");
        }
        let runtime = RuntimeConfig::load()?.context("没有已应用的核心配置")?;
        if runtime.identity() != identity {
            bail!("核心配置已改变，请刷新后重试");
        }
        Ok(runtime)
    }

    pub fn select_proxy(&self, identity: RuntimeIdentity, group: &str, name: &str) -> Result<()> {
        let mut operation = acquire_operation_with_timeout(Duration::ZERO)?;
        if *operation._state {
            bail!("application is shutting down");
        }
        operation.show(OperationState::Applying)?;
        let mut runtime = self.current_for_control(identity)?;
        if saved_selection(group)? != name {
            bail!("节点选择已被更新，请使用最新选择重试");
        }
        let previous = controller::probe(identity.mixed_port, group)?;
        if let Err(error) = controller::select_proxy(identity.mixed_port, group, name) {
            return match controller::select_proxy(identity.mixed_port, group, &previous) {
                Ok(()) => Err(error).context("节点切换失败，已恢复原选择"),
                Err(rollback) => Err(error).context(format!(
                    "节点切换结果无法确认，恢复原选择也失败：{rollback:#}"
                )),
            };
        }
        if group == GLOBAL_GROUP {
            runtime.strategy.global_selected = name.into();
        } else if let Some(saved) = runtime
            .strategy
            .groups
            .iter_mut()
            .find(|saved| saved.name == group)
        {
            saved.selected = name.into();
        }
        runtime.generation = next_generation(runtime.generation);
        if let Err(error) = runtime.save() {
            return match controller::select_proxy(identity.mixed_port, group, &previous) {
                Ok(()) => Err(error).context("记录运行选择失败，已恢复原节点"),
                Err(rollback) => {
                    Err(error).context(format!("记录运行选择失败且无法恢复原节点：{rollback:#}"))
                }
            };
        }
        if saved_selection(group)? != name {
            bail!("节点切换期间选择被再次修改；最新保存的选择仍待应用");
        }
        Ok(())
    }

    pub fn close_one(&self, identity: RuntimeIdentity, id: &str) -> Result<()> {
        let mut operation = acquire_operation_with_timeout(Duration::ZERO)?;
        if *operation._state {
            bail!("application is shutting down");
        }
        operation.show(OperationState::Applying)?;
        self.current_for_control(identity)?;
        controller::close_one(identity.mixed_port, id)
    }

    pub fn close_all(&self, identity: RuntimeIdentity) -> Result<()> {
        let mut operation = acquire_operation_with_timeout(Duration::ZERO)?;
        if *operation._state {
            bail!("application is shutting down");
        }
        operation.show(OperationState::Applying)?;
        self.current_for_control(identity)?;
        controller::close_all(identity.mixed_port)
    }

    fn probe_strategy(&self, strategy: &Strategy) -> Result<String> {
        if !self.is_running() || !mixed_listening(strategy.mixed_port) {
            bail!("核心或 Mixed 监听不可用");
        }
        let target = match strategy.mixed_mode {
            InboundMode::Direct => "DIRECT",
            InboundMode::Global => GLOBAL_GROUP,
            _ => strategy.default_group_name(),
        };
        controller::probe(strategy.mixed_port, target)
    }

    pub fn observe(&self) -> CoreHealth {
        self.observe_now();
        self.last_health()
    }

    /// Health for a status reply. It never starts a recovery: a status
    /// command must not restart the core as a child of the CLI.
    pub fn inspect(&self) -> CoreHealth {
        let health = self.last_health();
        if health.last_checked_at.is_some() || !is_wanted() {
            return health;
        }
        // No observer has run in this process, as in a local CLI.
        let Ok(Some(runtime)) = RuntimeConfig::load() else {
            return health;
        };
        // A ready core does not prove capture or DNS, so judge them the same
        // way the observer does.
        let extension = runtime
            .strategy
            .system_extension
            .then(crate::network_extension::status);
        self.probe_strategy(&runtime.strategy)
            .and_then(|proxy_now| runtime_health(&runtime, proxy_now, extension.as_ref()))
            .unwrap_or_else(|error| CoreHealth::failing(&format!("{error:#}")))
    }

    fn observe_now(&self) -> CoreHealth {
        if !is_wanted() {
            return self.last_health();
        }
        if self.is_busy() {
            return self.last_health();
        }
        let now = Instant::now();
        {
            let mut watch = self.health.lock().expect("supervisor health lock");
            let ui_visible = Self::is_ui_visible();
            let min_interval = compute_health_delay(
                true,
                false,
                watch.last.ready,
                watch.fails,
                watch.steady_ok_count,
                ui_visible,
            );
            if watch
                .last_check
                .map(|last| now.duration_since(last) < min_interval)
                .unwrap_or(false)
            {
                return watch.last.clone();
            }
            watch.last_check = Some(now);
        }
        let runtime = match RuntimeConfig::load_shared() {
            Ok(Some(runtime)) => runtime,
            _ => {
                let health = CoreHealth::failing("没有已应用的运行快照，请断开后重新连接");
                self.store_health(health.clone());
                return health;
            }
        };
        if runtime.strategy.tailscale {
            crate::tailscale::poll();
        }
        self.sample_resources(runtime.strategy.mixed_port, now);
        let extension = runtime
            .strategy
            .system_extension
            .then(crate::network_extension::status);
        let probe = self
            .probe_strategy(&runtime.strategy)
            .and_then(|proxy_now| runtime_health(&runtime, proxy_now, extension.as_ref()));
        if self.is_busy()
            || RuntimeConfig::load_shared()
                .ok()
                .flatten()
                .map(|current| current.generation)
                != Some(runtime.generation)
        {
            return self.last_health();
        }
        let probe = {
            let mut watch = self.health.lock().expect("supervisor health lock");
            watch.observe_runtime(&runtime, probe, extension.as_ref(), now)
        };
        match probe {
            Ok(health) => {
                if health.ready {
                    if let Some(request) = &runtime.extension_request {
                        if extension.as_ref().is_some_and(|s| s.is_running_for(request.revision)) {
                            crate::network_extension::prune_listener_ports(Some(request));
                        }
                    }
                    self.observe_egress(runtime.strategy.mixed_port, &health.proxy_now);
                }
                self.last_health()
            }
            Err(error) => self.note_failure((*runtime).clone(), now, &format!("{error:#}")),
        }
    }

    /// One `metrics` line keeps a history that outlives the UI, backing off
    /// when steady in the background and reusing fresh UI connection counts.
    fn sample_resources(&self, mixed_port: u16, now: Instant) {
        let interval = if Self::is_ui_visible() {
            RESOURCE_SAMPLE_INTERVAL
        } else {
            RESOURCE_SAMPLE_BG_INTERVAL
        };
        {
            let mut watch = self.health.lock().expect("supervisor health lock");
            if watch
                .last_resource_sample
                .is_some_and(|last| now.duration_since(last) < interval)
            {
                return;
            }
            watch.last_resource_sample = Some(now);
        }
        // A connect or apply opens the log itself; rotating under it would
        // overwrite the backup it just made.
        if !self.is_busy() {
            rotate_running_mihomo_log();
            crate::tailscale::rotate_log_if_large();
        }
        let connections = controller::recent_connection_count(Duration::from_secs(90))
            .map(|count| count.to_string())
            .unwrap_or_else(|| {
                controller::fetch_totals(mixed_port)
                    .map(|totals| totals.connection_count.to_string())
                    .unwrap_or_else(|_| "unknown".into())
            });
        let mut fields = vec![format!("connections={connections}")];
        for sample in crate::process::resource_samples() {
            fields.push(format!(
                "{}_rss_mb={} {}_cpu={}",
                sample.name,
                sample.rss_kb / 1024,
                sample.name,
                sample.cpu_percent
            ));
        }
        if let Some(mbuf) = crate::process::kernel_mbuf_sample() {
            fields.push(format!(
                "mbuf_2k={}/{}",
                mbuf.clusters_2k_used, mbuf.clusters_2k_total
            ));
            fields.push(format!("mbuf_denied={}", mbuf.denied));
            static LAST_MBUF_DENIED: AtomicU64 = AtomicU64::new(u64::MAX);
            // Record the first sample as baseline so pre-existing denials
            // since boot do not emit a spurious increase warning.
            let prev = LAST_MBUF_DENIED.swap(mbuf.denied, Ordering::Relaxed);
            if prev != u64::MAX && mbuf.denied > prev {
                log::warn(
                    "metrics",
                    format!(
                        "kernel mbuf denials increased: {prev} -> {} (mbuf_2k={}/{})",
                        mbuf.denied, mbuf.clusters_2k_used, mbuf.clusters_2k_total
                    ),
                );
            }
        }
        let fallbacks = controller::single_proxy_fallback_count();
        if fallbacks > 0 {
            fields.push(format!("single_proxy_fallbacks={fallbacks}"));
        }
        log::info("metrics", fields.join(" "));
    }

    fn observe_egress(&self, mixed_port: u16, proxy_now: &str) {
        let now = Instant::now();
        {
            let mut watch = self.health.lock().expect("supervisor health lock");
            let interval = if Self::is_ui_visible() || watch.egress_ok != Some(true) {
                EGRESS_PROBE_INTERVAL
            } else {
                EGRESS_PROBE_BG_INTERVAL
            };
            if watch
                .last_egress_check
                .is_some_and(|last| now.duration_since(last) < interval)
            {
                return;
            }
            watch.last_egress_check = Some(now);
        }
        let result = controller::probe_proxy_delay(mixed_port, proxy_now);
        let mut watch = self.health.lock().expect("supervisor health lock");
        watch.egress_checked_at = Some(now_millis());
        // Log transitions only: a line every probe would bury real events.
        let was_ok = watch.egress_ok;
        match result {
            Ok(delay) => {
                watch.egress_ok = Some(true);
                watch.egress_delay_ms = Some(delay);
                watch.egress_error = None;
                if was_ok != Some(true) {
                    log::info(
                        "supervisor",
                        format!("egress probe ok proxy={proxy_now} delay_ms={delay}"),
                    );
                }
            }
            Err(error) => {
                let error = format!("{error:#}");
                watch.egress_ok = Some(false);
                watch.egress_delay_ms = None;
                watch.egress_error = Some(error.clone());
                if was_ok != Some(false) {
                    log::warn(
                        "supervisor",
                        format!("egress probe failed proxy={proxy_now}: {error}"),
                    );
                }
            }
        }
        let mut health = watch.last.clone();
        health.egress_ok = watch.egress_ok;
        health.egress_delay_ms = watch.egress_delay_ms;
        health.egress_checked_at = watch.egress_checked_at;
        health.egress_error = watch.egress_error.clone();
        watch.last = health;
    }

    /// Keeps `system_proxy_error`: only the next sync may clear it, and it is
    /// hidden while disconnected.
    fn reset_health(&self) {
        let mut watch = self.health.lock().expect("supervisor health lock");
        let system_proxy_error = watch.system_proxy_error.take();
        *watch = HealthWatch {
            system_proxy_error,
            ..HealthWatch::default()
        };
    }

    fn note_failure(&self, runtime: RuntimeConfig, now: Instant, reason: &str) -> CoreHealth {
        let (fails, recoveries, last_recover) = {
            let mut watch = self.health.lock().expect("supervisor health lock");
            watch.last_check = Some(now);
            watch.fails = watch.fails.saturating_add(1);
            watch.steady_ok_count = 0;
            watch.last_failure = Some(reason.to_string());
            (watch.fails, watch.recoveries, watch.last_recover)
        };
        let note = match recovery_step(fails, recoveries, last_recover, now) {
            RecoveryStep::Confirm => "正在确认",
            RecoveryStep::Wait => "等待自动重试",
            RecoveryStep::Recover => return self.recover(runtime, now),
            RecoveryStep::GiveUp => return self.give_up(runtime.generation, reason),
        };
        let health = CoreHealth::failing(&format!("{reason}；{note}"));
        let mut health = health;
        health.consecutive_failures = fails;
        health.recoveries = recoveries;
        health.last_recovery_at = self
            .health
            .lock()
            .expect("supervisor health lock")
            .last_recovery_at;
        self.store_health(health.clone());
        if fails == 1 || fails == FAIL_BEFORE_RETRY {
            log::warn(
                "supervisor",
                format!(
                    "core probe failed generation={} consecutive_failures={fails} recoveries={recoveries}: {reason}",
                    runtime.generation
                ),
            );
        }
        health
    }

    // Capture and DNS fail open to Direct without a backend, but a system proxy
    // left on a dead Mixed port breaks every proxied app, so exhausting
    // recovery releases everything exactly like a disconnect.
    fn give_up(&self, generation: u64, reason: &str) -> CoreHealth {
        let Ok(mut operation) = acquire_operation_with_timeout(Duration::ZERO) else {
            return self.last_health();
        };
        if *operation._state || !is_wanted() {
            return self.last_health();
        }
        if RuntimeConfig::load()
            .ok()
            .flatten()
            .map(|current| current.generation)
            != Some(generation)
        {
            return self.last_health();
        }
        log::error(
            "supervisor",
            format!("runtime recovery exhausted: {reason}"),
        );
        let _ = operation.show(OperationState::Disconnecting);
        let result = self.disconnect_inner(None).and_then(|()| set_wanted(false));
        match result {
            Ok(()) => {
                let mut watch = self.health.lock().expect("supervisor health lock");
                let note = match watch.released.take() {
                    None => format!("运行状态多次恢复失败，已自动断开并恢复系统网络设置：{reason}"),
                    Some(proxy) => format!("运行状态多次恢复失败，已自动断开：{reason}。{proxy}"),
                };
                *watch = HealthWatch::default();
                watch.released = Some(note.clone());
                CoreHealth {
                    note: Some(note),
                    ..CoreHealth::idle()
                }
            }
            Err(error) => {
                log::error(
                    "supervisor",
                    format!("give-up disconnect failed: {error:#}"),
                );
                OPERATION_STATE.store(OperationState::Error as u8, Ordering::Release);
                let health = CoreHealth::failing(&format!(
                    "运行状态多次恢复失败，自动断开未完成，将重试：{error:#}"
                ));
                let mut watch = self.health.lock().expect("supervisor health lock");
                watch.last_recover = Some(Instant::now());
                watch.last_failure = health.last_failure.clone();
                watch.last = health.clone();
                health
            }
        }
    }

    fn recover(&self, mut runtime: RuntimeConfig, now: Instant) -> CoreHealth {
        let Ok(mut operation) = acquire_operation_with_timeout(Duration::ZERO) else {
            return self.last_health();
        };
        if *operation._state || !is_wanted() {
            return CoreHealth::idle();
        }
        // Another process may have completed an apply between probe and lock.
        if RuntimeConfig::load()
            .ok()
            .flatten()
            .map(|current| current.generation)
            != Some(runtime.generation)
        {
            return self.last_health();
        }
        if operation.show(OperationState::Connecting).is_err() {
            return self.last_health();
        }
        {
            let mut watch = self.health.lock().expect("supervisor health lock");
            watch.last_recover = Some(now);
            watch.recoveries = watch.recoveries.saturating_add(1);
            watch.recovery_generation = Some(runtime.activation_generation);
            watch.recovery_committed = false;
            watch.pending_since = None;
            watch.fails = 0;
            watch.last_recovery_at = Some(now_millis());
        }
        log::warn(
            "supervisor",
            format!(
                "core recovery attempt={} generation={}",
                self.health
                    .lock()
                    .expect("supervisor health lock")
                    .recoveries,
                runtime.generation
            ),
        );
        let mut core_changed = false;
        let result = (|| -> Result<CoreHealth> {
            runtime.validate_extension_snapshot()?;
            paths::atomic_write(&paths::runtime_yaml_path()?, runtime.yaml.as_bytes())?;
            self.disconnect_inner(None)?;
            core_changed = true;
            let health = self.start_runtime(&mut runtime)?;
            runtime.generation = next_generation(runtime.generation);
            runtime.activation_generation = runtime.generation;
            runtime.save()?;
            if !is_wanted() {
                bail!("连接操作已取消");
            }
            self.sync_system_proxy(&runtime.strategy);
            self.health
                .lock()
                .expect("supervisor health lock")
                .recovery_submitted(runtime.activation_generation, Instant::now());
            Ok(health)
        })();
        let result = result.or_else(|error| {
            if core_changed {
                self.disconnect_inner(None)
                    .context(format!("恢复失败后清理未完成；原错误：{error:#}"))?;
            }
            Err(error)
        });
        let result = self.finish_cancelled(result);
        let health = match result {
            Ok(mut health) => {
                if health.ready {
                    self.reset_health();
                }
                let note = if health.ready {
                    "已使用上次有效配置恢复运行"
                } else {
                    "恢复请求已提交"
                };
                health.note = Some(match health.note {
                    Some(detail) => format!("{note}；{detail}"),
                    None => note.into(),
                });
                health
            }
            Err(error) => {
                OPERATION_STATE.store(OperationState::Error as u8, Ordering::Release);
                let reason = format!("运行恢复失败：{error:#}");
                log::warn("supervisor", &reason);
                self.health
                    .lock()
                    .expect("supervisor health lock")
                    .last_failure = Some(reason.clone());
                CoreHealth::failing(&reason)
            }
        };
        self.store_health(health.clone());
        health
    }

    fn finish_cancelled<T>(&self, result: Result<T>) -> Result<T> {
        // Preserve cancellation cleanup if disconnect timed out acquiring our
        // lock, but do not repeat a stop whose completion is still unconfirmed.
        let stop_unconfirmed = result
            .as_ref()
            .err()
            .is_some_and(|error| error.downcast_ref::<CaptureStopUnconfirmed>().is_some());
        if !stop_unconfirmed && !is_wanted() && self.is_running() {
            if let Err(cleanup) = self.disconnect_inner(None) {
                return match result {
                    Ok(_) => Err(cleanup).context("断开核心失败"),
                    Err(error) => Err(error).context(format!("取消后的清理失败：{cleanup:#}")),
                };
            }
        }
        result
    }

    fn record_result<T>(&self, result: &Result<T>) {
        if let Err(error) = result {
            OPERATION_STATE.store(OperationState::Error as u8, Ordering::Release);
            let mut health = self.last_health();
            health.note = Some(format!("{error:#}"));
            health.last_failure = health.note.clone();
            self.store_health(health);
        }
    }

    fn store_health(&self, health: CoreHealth) {
        let mut watch = self.health.lock().expect("supervisor health lock");
        let mut health = health;
        health.consecutive_failures = watch.fails;
        health.recoveries = watch.recoveries;
        health.last_recovery_at = watch.last_recovery_at;
        if health.last_failure.is_none() {
            health.last_failure = watch.last_failure.clone();
        }
        health.egress_ok = watch.egress_ok;
        health.egress_delay_ms = watch.egress_delay_ms;
        health.egress_checked_at = watch.egress_checked_at;
        health.egress_error = watch.egress_error.clone();
        if health.last_checked_at.is_none() {
            health.last_checked_at = Some(now_millis());
        }
        watch.last = health;
    }
}

/// The core appends through one descriptor for its whole life, so a long
/// session is rotated by copying the file aside and truncating it in place.
fn rotate_running_mihomo_log() {
    let Ok(path) = paths::mihomo_log_path() else {
        return;
    };
    if !fs::metadata(&path).is_ok_and(|meta| meta.len() >= MIHOMO_LOG_MAX_BYTES) {
        return;
    }
    let rotated = fs::copy(&path, path.with_extension("log.1")).and_then(|_| {
        OpenOptions::new()
            .write(true)
            .open(&path)
            .and_then(|file| file.set_len(0))
    });
    match rotated {
        Ok(()) => log::info("supervisor", "rotated mihomo log of the running core"),
        Err(error) => log::warn("supervisor", format!("mihomo log rotation failed: {error}")),
    }
}

fn open_mihomo_log(generation: u64) -> Result<File> {
    let path = paths::mihomo_log_path()?;
    if fs::metadata(&path)
        .map(|meta| meta.len() >= MIHOMO_LOG_MAX_BYTES)
        .unwrap_or(false)
    {
        let backup = path.with_extension("log.1");
        let _ = fs::rename(&path, backup);
        log::info(
            "supervisor",
            format!("rotated mihomo log before runtime generation={generation}"),
        );
    }
    OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
        .context("mihomo.log")
}

fn runtime_health(
    runtime: &RuntimeConfig,
    proxy_now: String,
    extension: Option<&crate::network_extension::RuntimeStatus>,
) -> Result<CoreHealth> {
    use crate::network_extension::{DnsPhase, Phase};

    if !runtime.strategy.system_extension {
        return Ok(CoreHealth::ready(proxy_now));
    }
    let request = runtime
        .extension_request
        .as_ref()
        .context("运行快照缺少系统接管凭据，请先断开再连接")?;
    let status = extension.context("无法读取系统接管状态")?;
    if status.is_running_for(request.revision) {
        return Ok(CoreHealth::ready(proxy_now));
    }
    let capture = status.message.as_deref().unwrap_or(status.phase_label());
    let dns = status.dns_message.as_deref().unwrap_or(status.dns_label());
    let note = format!("系统接管：{capture}；DNS：{dns}");
    if status.observed {
        if status.desired_revision != request.revision {
            bail!("系统接管配置修订不匹配；{note}");
        }
        if status.dns_phase == DnsPhase::Failed {
            bail!("{note}");
        }
        let pending = status.is_pending()
            || matches!(status.phase, Phase::WaitingApproval | Phase::RequiresReboot)
            || (status.phase == Phase::Running
                && status.capture_enabled
                && status.applied_revision == Some(request.revision)
                && matches!(
                    status.dns_phase,
                    DnsPhase::Waiting | DnsPhase::Unknown | DnsPhase::Stopping
                ));
        if !pending {
            bail!("{note}");
        }
    }
    Ok(CoreHealth {
        wanted: true,
        ready: false,
        note: Some(format!("核心已就绪；{note}")),
        proxy_now,
        last_checked_at: Some(now_millis()),
        ..CoreHealth::idle()
    })
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum RecoveryStep {
    Confirm,
    Wait,
    Recover,
    GiveUp,
}

fn recovery_step(
    fails: u32,
    recoveries: u32,
    last_recover: Option<Instant>,
    now: Instant,
) -> RecoveryStep {
    if fails < FAIL_BEFORE_RETRY {
        RecoveryStep::Confirm
    } else if last_recover.is_some_and(|at| now.duration_since(at) < RECOVER_INTERVAL) {
        RecoveryStep::Wait
    } else if recoveries >= MAX_RECOVERIES {
        RecoveryStep::GiveUp
    } else {
        RecoveryStep::Recover
    }
}

fn next_generation(previous: u64) -> u64 {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    (now.min(u64::MAX as u128) as u64).max(previous.saturating_add(1))
}

fn now_millis() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis()
        .min(u64::MAX as u128) as u64
}

fn saved_selection(group: &str) -> Result<String> {
    let bytes = fs::read(paths::strategy_path()?).context("read saved proxy selection")?;
    let draft: Strategy = serde_json::from_slice(&bytes).context("read saved proxy selection")?;
    if group == GLOBAL_GROUP {
        return Ok(draft.global_selected);
    }
    draft
        .groups
        .into_iter()
        .find(|saved| saved.name == group)
        .map(|saved| saved.selected)
        .context("所选节点组已被删除或重命名")
}

fn validate_runtime_config(yaml: &Path) -> Result<()> {
    let bin = paths::bundled_mihomo();
    if !bin.is_file() {
        bail!(
            "mihomo binary missing at {}. Run scripts/fetch-mihomo.sh",
            bin.display()
        );
    }
    // Mihomo's parser can echo credential-bearing proxy entries on failure.
    // Keep raw diagnostics private and report only a safe location/category.
    let output = mihomo_command(&bin)?
        .arg("-t")
        .arg("-f")
        .arg(yaml)
        .output()
        .context("mihomo -t")?;
    if !output.status.success() {
        let detail = mihomo_validation_detail(&output);
        if detail.is_empty() {
            bail!("候选配置未通过 Mihomo 校验；运行配置未改变");
        }
        bail!("候选配置未通过 Mihomo 校验：{detail}；运行配置未改变");
    }
    Ok(())
}

fn mihomo_validation_detail(output: &std::process::Output) -> String {
    let stderr = String::from_utf8_lossy(&output.stderr);
    let stdout = String::from_utf8_lossy(&output.stdout);
    let text = if stderr.trim().is_empty() {
        stdout
    } else {
        stderr
    };
    let line = text
        .lines()
        .find(|line| line.contains("level=error"))
        .or_else(|| text.lines().rev().find(|line| !line.trim().is_empty()))
        .unwrap_or_default();
    let message = line
        .split_once("msg=\"")
        .map(|(_, value)| value.trim_end_matches('"'))
        .unwrap_or(line)
        .replace("\\\"", "\"")
        .to_ascii_lowercase();
    static GROUP_RE: OnceLock<regex::Regex> = OnceLock::new();
    static PROXY_RE: OnceLock<regex::Regex> = OnceLock::new();
    static RULE_RE: OnceLock<regex::Regex> = OnceLock::new();
    static YAML_RE: OnceLock<regex::Regex> = OnceLock::new();
    let location = if let Some(caps) = GROUP_RE
        .get_or_init(|| regex::Regex::new(r"proxy group\[(\d+)\]").expect("static pattern"))
        .captures(&message)
    {
        format!("代理组 #{}", &caps[1])
    } else if let Some(caps) = PROXY_RE
        .get_or_init(|| regex::Regex::new(r"proxy (\d+):").expect("static pattern"))
        .captures(&message)
    {
        format!("节点 #{}", &caps[1])
    } else if let Some(caps) = RULE_RE
        .get_or_init(|| regex::Regex::new(r"rules\[(\d+)\]").expect("static pattern"))
        .captures(&message)
    {
        format!("规则 #{}", &caps[1])
    } else if let Some(caps) = YAML_RE
        .get_or_init(|| regex::Regex::new(r"yaml: line (\d+)").expect("static pattern"))
        .captures(&message)
    {
        format!("YAML 第 {} 行", &caps[1])
    } else {
        "候选配置".into()
    };
    let reason = if message.contains("unsupport proxy type") {
        "节点类型不受当前 Mihomo 支持"
    } else if message.contains("not found") {
        "引用了不存在的节点或节点组"
    } else if message.contains("cannot parse") || message.contains("invalid syntax") {
        "字段格式错误"
    } else if message.contains("yaml:") || message.contains("did not find expected") {
        "YAML 结构错误"
    } else if message.contains("missing") || message.contains("required") {
        "缺少必要字段"
    } else {
        "Mihomo 拒绝了配置"
    };
    format!("{location}{reason}")
}

fn cancellation_revision() -> Result<Vec<u8>> {
    match fs::read(paths::data_dir()?.join("core.cancel")) {
        Ok(bytes) => Ok(bytes),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(Vec::new()),
        Err(error) => Err(error).context("read pending cancellation"),
    }
}

fn cancel_pending_connect() -> Result<()> {
    paths::atomic_write(
        &paths::data_dir()?.join("core.cancel"),
        uuid::Uuid::new_v4().to_string().as_bytes(),
    )
}

fn is_wanted() -> bool {
    paths::wanted_path()
        .map(|path| path.is_file())
        .unwrap_or(false)
}

fn set_wanted(on: bool) -> Result<()> {
    let path = paths::wanted_path()?;
    if on {
        paths::atomic_write(&path, b"1")?;
    } else if let Err(error) = fs::remove_file(path) {
        if error.kind() != std::io::ErrorKind::NotFound {
            return Err(error).context("clear core connection intent");
        }
    }
    Ok(())
}

fn mixed_listening(port: u16) -> bool {
    let Ok(addr) = format!("127.0.0.1:{port}").parse() else {
        return false;
    };
    TcpStream::connect_timeout(&addr, Duration::from_millis(80)).is_ok()
}

fn owned_listen_ports(mixed_port: u16) -> [u16; 4] {
    [
        mixed_port,
        crate::endpoints::network_extension_socks_port(mixed_port),
        crate::endpoints::controller_port(mixed_port),
        crate::endpoints::DNS_LISTEN_PORT,
    ]
}

fn reclaim_owned_mihomo(mixed_port: Option<u16>, already_stopped: Option<i32>) -> Result<bool> {
    let mut pids = BTreeSet::new();
    if let Some(pid) = read_pid_file() {
        pids.insert(pid);
    }
    pids.extend(process::pids_named("mihomo"));
    if let Some(port) = mixed_port {
        for owned in owned_listen_ports(port) {
            pids.extend(pids_listening_tcp(owned));
            if owned == crate::endpoints::DNS_LISTEN_PORT {
                pids.extend(pids_bound_udp(owned));
            }
        }
    }
    let mut stopped = already_stopped.is_some();
    let mut survivors = Vec::new();
    for pid in pids {
        if already_stopped == Some(pid) || !is_leftover_mihomo_pid(pid) {
            continue;
        }
        log::info("supervisor", format!("stopping leftover mihomo pid {pid}"));
        if !process::terminate_pid(pid) {
            survivors.push(pid);
        }
        stopped = true;
    }
    if !survivors.is_empty() {
        bail!("遗留的 mihomo 进程未能退出（pid {survivors:?}），端口仍被占用");
    }
    if let Some(port) = mixed_port {
        wait_for_port_free(port);
    }
    Ok(stopped)
}

fn read_pid_file() -> Option<i32> {
    let path = paths::pid_path().ok()?;
    fs::read_to_string(path).ok()?.trim().parse().ok()
}

fn wait_for_port_free(port: u16) {
    let deadline = Instant::now() + Duration::from_secs(3);
    while mixed_listening(port) && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(50));
    }
}

fn wait_for_owned_ports_free(mixed_port: u16) {
    let deadline = Instant::now() + Duration::from_secs(3);
    while Instant::now() < deadline {
        let busy = owned_listen_ports(mixed_port).iter().any(|port| {
            if *port == crate::endpoints::DNS_LISTEN_PORT {
                !pids_listening_tcp(*port).is_empty() || !pids_bound_udp(*port).is_empty()
            } else {
                !pids_listening_tcp(*port).is_empty()
            }
        });
        if !busy {
            return;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    wait_for_port_free(mixed_port);
}

fn pid_owns_tcp_listen(pid: i32, port: u16) -> bool {
    pids_listening_tcp(port).contains(&pid)
}

fn pid_owns_dns(pid: i32) -> bool {
    pid_owns_tcp_listen(pid, crate::endpoints::DNS_LISTEN_PORT)
        || pids_bound_udp(crate::endpoints::DNS_LISTEN_PORT).contains(&pid)
}

fn lsof_bin() -> &'static str {
    if Path::new("/usr/sbin/lsof").is_file() {
        "/usr/sbin/lsof"
    } else {
        "lsof"
    }
}

fn pids_from_lsof(args: &[&str]) -> Vec<i32> {
    let Ok(output) = Command::new(lsof_bin()).args(args).output() else {
        log::warn("supervisor", "lsof unavailable while reclaiming mihomo");
        return Vec::new();
    };
    process::parse_pid_lines(&output.stdout)
}

fn pids_listening_tcp(port: u16) -> Vec<i32> {
    let spec = format!("-iTCP:{port}");
    pids_from_lsof(&["-nP", &spec, "-sTCP:LISTEN", "-t"])
}

fn pids_bound_udp(port: u16) -> Vec<i32> {
    let spec = format!("-iUDP:{port}");
    pids_from_lsof(&["-nP", &spec, "-t"])
}

fn is_our_mihomo_exe(exe: &Path) -> bool {
    if exe.file_name().and_then(|name| name.to_str()) != Some("mihomo") {
        return false;
    }
    let bundled = paths::bundled_mihomo();
    if exe == bundled {
        return true;
    }
    if let (Ok(exe), Ok(bundled)) = (fs::canonicalize(exe), fs::canonicalize(&bundled)) {
        if exe == bundled {
            return true;
        }
    }
    exe.components()
        .any(|component| component.as_os_str() == "myproxy.app")
}

fn is_our_mihomo_pid(pid: i32) -> bool {
    process_exe(pid)
        .map(|exe| is_our_mihomo_exe(&exe))
        .unwrap_or(false)
}

/// Sparkle deletes the previous bundle after an update, so a core left running
/// from it has no readable executable path; its `-d` argument still names our data dir.
/// Only reclaim may act on that, never adopt it.
fn is_leftover_mihomo_pid(pid: i32) -> bool {
    match process_exe(pid) {
        Some(exe) => is_our_mihomo_exe(&exe),
        None => match (paths::data_dir(), process::process_command(pid)) {
            (Ok(data_dir), Some(command)) => is_mihomo_command_for(&command, &data_dir),
            _ => false,
        },
    }
}

fn is_mihomo_command_for(command: &str, data_dir: &Path) -> bool {
    let Some((program, args)) = command.split_once(" -d ") else {
        return false;
    };
    let data_dir = data_dir.to_string_lossy();
    program.rsplit('/').next() == Some("mihomo")
        && args
            .strip_prefix(data_dir.as_ref())
            .is_some_and(|rest| rest.is_empty() || rest.starts_with(' '))
}

fn process_exe(pid: i32) -> Option<PathBuf> {
    #[cfg(target_os = "macos")]
    {
        extern "C" {
            fn proc_pidpath(pid: i32, buffer: *mut libc::c_void, buffersize: u32) -> i32;
        }
        let mut buf = [0u8; 4096];
        let n = unsafe { proc_pidpath(pid, buf.as_mut_ptr().cast(), buf.len() as u32) };
        if n <= 0 {
            return None;
        }
        let path = std::str::from_utf8(&buf[..n as usize]).ok()?;
        Some(PathBuf::from(path))
    }
    #[cfg(target_os = "linux")]
    {
        fs::read_link(format!("/proc/{pid}/exe")).ok()
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    {
        let _ = pid;
        None
    }
}

fn must_respawn_core(
    spawned_here: bool,
    running: bool,
    running_tun: bool,
    running_se: bool,
    running_port: Option<u16>,
    strategy: &Strategy,
) -> bool {
    !spawned_here
        || needs_reconnect(
            running,
            true,
            running_tun,
            running_se,
            running_port,
            strategy,
        )
}

fn needs_reconnect(
    running: bool,
    wanted: bool,
    running_tun: bool,
    running_se: bool,
    running_port: Option<u16>,
    strategy: &Strategy,
) -> bool {
    (running
        && (running_tun != strategy.tun
            || running_se != strategy.system_extension
            || running_port != Some(strategy.mixed_port)))
        || (!running && wanted)
}

fn pid_file_alive(port: Option<u16>) -> bool {
    let Ok(path) = paths::pid_path() else {
        return false;
    };
    let Ok(raw_pid) = fs::read_to_string(&path) else {
        return false;
    };
    let Ok(pid) = raw_pid.trim().parse::<i32>() else {
        return false;
    };
    if !is_our_mihomo_pid(pid) || unsafe { libc::kill(pid, 0) != 0 } {
        let _ = fs::remove_file(path);
        return false;
    }
    if let Some(port) = port {
        if !mixed_listening(port) {
            return false;
        }
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::network_extension::{DnsPhase, Phase, RuntimeStatus};

    #[test]
    fn runtime_identity_keeps_mixed_lan_compatible_with_old_snapshots() {
        let old: RuntimeIdentity =
            serde_json::from_str(r#"{"generation":1,"mixed_port":7890}"#).expect("old identity");
        assert!(!old.mixed_lan);
        let current = RuntimeIdentity {
            generation: 2,
            mixed_port: 7890,
            mixed_lan: true,
        };
        assert_eq!(
            serde_json::to_value(current)
                .expect("identity")
                .get("mixed_lan")
                .and_then(serde_json::Value::as_bool),
            Some(true)
        );
    }

    fn extension_runtime() -> (RuntimeConfig, RuntimeStatus) {
        let strategy = Strategy {
            system_extension: true,
            ..Strategy::default()
        };
        let request = crate::network_extension::inbound_plan(&strategy);
        let status = RuntimeStatus {
            phase: Phase::Running,
            dns_phase: DnsPhase::Running,
            observed: true,
            desired_revision: request.revision,
            applied_revision: Some(request.revision),
            capture_enabled: true,
            fail_open: true,
            message: None,
            dns_message: None,
        };
        let runtime = RuntimeConfig {
            strategy,
            catalog: Catalog::default(),
            yaml: String::new(),
            extension_request: Some(request),
            generation: 41,
            activation_generation: 17,
        };
        (runtime, status)
    }

    #[test]
    fn healthy_core_does_not_hide_failed_capture_or_dns() {
        let (runtime, mut status) = extension_runtime();
        assert!(
            runtime_health(&runtime, "node".into(), Some(&status))
                .unwrap()
                .ready
        );
        status.phase = Phase::Failed;
        status.message = Some("capture disconnected".into());
        assert!(runtime_health(&runtime, "node".into(), Some(&status)).is_err());
        status.phase = Phase::Running;
        status.dns_phase = DnsPhase::Failed;
        status.dns_message = Some("DNS startup failed".into());
        assert!(runtime_health(&runtime, "node".into(), Some(&status)).is_err());
    }

    #[test]
    fn applied_extension_health_requires_capture_and_matching_revisions() {
        let (mut runtime, status) = extension_runtime();
        let mut disabled = status.clone();
        disabled.capture_enabled = false;
        assert!(runtime_health(&runtime, "node".into(), Some(&disabled)).is_err());
        let mut stale = status.clone();
        stale.applied_revision = Some(status.desired_revision + 1);
        assert!(runtime_health(&runtime, "node".into(), Some(&stale)).is_err());
        stale = status.clone();
        stale.desired_revision += 1;
        assert!(runtime_health(&runtime, "node".into(), Some(&stale)).is_err());

        // Only the applied strategy decides whether capture is required.
        runtime.strategy.system_extension = false;
        assert!(
            runtime_health(&runtime, "node".into(), Some(&disabled))
                .unwrap()
                .ready
        );
        runtime.extension_request = None;
        assert!(runtime_health(&runtime, "node".into(), None).unwrap().ready);
        runtime.strategy.system_extension = true;
        assert!(runtime_health(&runtime, "node".into(), Some(&status)).is_err());
    }

    #[test]
    fn extension_startup_and_unknown_status_have_a_bounded_wait() {
        let (runtime, status) = extension_runtime();
        let now = Instant::now();
        for (phase, dns_phase, observed) in [
            (Phase::Requesting, DnsPhase::Waiting, true),
            (Phase::Stopping, DnsPhase::Stopping, true),
            (Phase::Running, DnsPhase::Waiting, true),
            (Phase::Running, DnsPhase::Unknown, true),
            (Phase::Running, DnsPhase::Running, false),
        ] {
            let pending = RuntimeStatus {
                phase,
                dns_phase,
                observed,
                ..status.clone()
            };
            let mut watch = HealthWatch::default();
            for at in [now, now + EXTENSION_STARTUP_TIMEOUT - HEALTH_INTERVAL] {
                let health = watch
                    .observe_runtime(
                        &runtime,
                        runtime_health(&runtime, "node".into(), Some(&pending)),
                        Some(&pending),
                        at,
                    )
                    .unwrap();
                assert!(!health.ready);
                assert_eq!(watch.fails, 0);
            }
            watch.fails = FAIL_BEFORE_RETRY - 1;
            let error = watch
                .observe_runtime(
                    &runtime,
                    runtime_health(&runtime, "node".into(), Some(&pending)),
                    Some(&pending),
                    now + EXTENSION_STARTUP_TIMEOUT,
                )
                .unwrap_err();
            assert!(error.to_string().contains("就绪超时"));
            assert_eq!(watch.fails, FAIL_BEFORE_RETRY - 1);
            assert_eq!(
                recovery_step(watch.fails + 1, watch.recoveries, None, now),
                RecoveryStep::Recover
            );
        }
    }

    #[test]
    fn authorization_and_reboot_waits_do_not_restart_a_healthy_core() {
        let (runtime, status) = extension_runtime();
        let now = Instant::now();
        for phase in [Phase::WaitingApproval, Phase::RequiresReboot] {
            let pending = RuntimeStatus {
                phase,
                dns_phase: DnsPhase::Unknown,
                ..status.clone()
            };
            let mut watch = HealthWatch {
                recoveries: 2,
                ..HealthWatch::default()
            };
            watch.recovery_submitted(runtime.activation_generation, now);
            for at in [now, now + EXTENSION_STARTUP_TIMEOUT * 10] {
                assert!(
                    !watch
                        .observe_runtime(
                            &runtime,
                            runtime_health(&runtime, "node".into(), Some(&pending)),
                            Some(&pending),
                            at,
                        )
                        .unwrap()
                        .ready
                );
                assert_eq!(watch.recoveries, 2);
                assert_eq!(watch.fails, 0);
                assert!(watch.pending_since.is_none());
            }
            assert!(watch
                .observe_runtime(
                    &runtime,
                    Err(anyhow::anyhow!("core exited")),
                    Some(&pending),
                    now,
                )
                .is_err());
        }
    }

    #[test]
    fn async_recovery_keeps_attempts_until_capture_and_dns_are_current() {
        let (mut runtime, status) = extension_runtime();
        let now = Instant::now();
        let mut watch = HealthWatch {
            recoveries: MAX_RECOVERIES,
            recovery_generation: Some(runtime.activation_generation),
            ..HealthWatch::default()
        };
        assert!(watch
            .observe_runtime(
                &runtime,
                runtime_health(&runtime, "node".into(), Some(&status)),
                Some(&status),
                now,
            )
            .unwrap_err()
            .to_string()
            .contains("恢复未完成"));

        runtime.generation += 1;
        runtime.activation_generation = runtime.generation;
        watch.recovery_submitted(runtime.activation_generation, now);
        let mut pending = RuntimeStatus {
            phase: Phase::Requesting,
            dns_phase: DnsPhase::Waiting,
            ..status.clone()
        };
        for selection in 0..2 {
            runtime.generation += selection;
            assert!(
                !watch
                    .observe_runtime(
                        &runtime,
                        runtime_health(&runtime, "node".into(), Some(&pending)),
                        Some(&pending),
                        now,
                    )
                    .unwrap()
                    .ready
            );
            assert_eq!(watch.recoveries, MAX_RECOVERIES);
            assert_eq!(
                watch.recovery_generation,
                Some(runtime.activation_generation)
            );
        }
        pending.phase = Phase::Running;
        pending.dns_phase = DnsPhase::Failed;
        assert!(watch
            .observe_runtime(
                &runtime,
                runtime_health(&runtime, "node".into(), Some(&pending)),
                Some(&pending),
                now,
            )
            .is_err());
        assert_eq!(
            recovery_step(FAIL_BEFORE_RETRY, watch.recoveries, None, now),
            RecoveryStep::GiveUp
        );
        assert!(
            watch
                .observe_runtime(
                    &runtime,
                    runtime_health(&runtime, "node".into(), Some(&status)),
                    Some(&status),
                    now,
                )
                .unwrap()
                .ready
        );
        assert_eq!(watch.recoveries, 0);
        assert!(watch.recovery_generation.is_none());
    }

    #[test]
    fn a_new_user_activation_resets_previous_recovery_attempts() {
        let (runtime, status) = extension_runtime();
        let mut watch = HealthWatch {
            recoveries: MAX_RECOVERIES,
            recovery_generation: Some(runtime.activation_generation - 1),
            ..HealthWatch::default()
        };
        assert!(
            watch
                .observe_runtime(
                    &runtime,
                    runtime_health(&runtime, "node".into(), Some(&status)),
                    Some(&status),
                    Instant::now(),
                )
                .unwrap()
                .ready
        );
        assert_eq!(watch.recoveries, 0);
    }

    #[test]
    fn runtime_snapshot_activation_identity_is_backward_compatible() {
        for activation_generation in [None, Some(17_u64)] {
            let mut snapshot = serde_json::json!({
                "strategy": Strategy::default(),
                "catalog": Catalog::default(),
                "yaml": "",
                "generation": 41,
            });
            if let Some(generation) = activation_generation {
                snapshot["activation_generation"] = generation.into();
            }
            let runtime: RuntimeConfig = serde_json::from_value(snapshot).unwrap();
            let persisted = serde_json::to_value(&runtime).unwrap();
            assert_eq!(
                persisted["activation_generation"],
                activation_generation.unwrap_or(0)
            );
        }
    }

    #[test]
    fn queued_apply_observes_shutdown() {
        *OPERATION.lock().unwrap() = true;
        let (ready, started) = std::sync::mpsc::channel();
        let queued = std::thread::spawn(move || {
            // A regressed guard still fails before any disk or core operations.
            let strategy = Strategy {
                exclude_filter: "[".into(),
                ..Strategy::default()
            };
            ready.send(()).unwrap();
            Supervisor::default()
                .apply(&strategy)
                .unwrap_err()
                .to_string()
        });
        started.recv().unwrap();
        assert_eq!(queued.join().unwrap(), "application is shutting down");
        *OPERATION.lock().unwrap() = false;
    }

    #[test]
    fn recovery_gives_up_only_after_exhausting_retries() {
        let then = Instant::now();
        let now = then + RECOVER_INTERVAL * 2;
        let recent = Some(now);
        let old = Some(then);
        assert_eq!(recovery_step(2, 0, None, now), RecoveryStep::Confirm);
        assert_eq!(recovery_step(3, 0, None, now), RecoveryStep::Recover);
        assert_eq!(recovery_step(3, 1, recent, now), RecoveryStep::Wait);
        assert_eq!(recovery_step(3, 4, old, now), RecoveryStep::Recover);
        assert_eq!(recovery_step(2, 5, recent, now), RecoveryStep::Confirm);
        assert_eq!(recovery_step(3, 5, recent, now), RecoveryStep::Wait);
        assert_eq!(recovery_step(3, 5, old, now), RecoveryStep::GiveUp);
    }

    #[test]
    fn port_change_requires_reconnect() {
        let strategy = Strategy {
            mixed_port: 7891,
            ..Strategy::default()
        };
        assert!(needs_reconnect(
            true,
            true,
            strategy.tun,
            strategy.system_extension,
            Some(7890),
            &strategy,
        ));
    }

    #[test]
    fn mixed_port_notifies_update_proxy_hook() {
        use std::sync::atomic::{AtomicU16, Ordering};
        static PORT: AtomicU16 = AtomicU16::new(1);
        fn hook(port: Option<u16>) {
            PORT.store(port.unwrap_or(0), Ordering::SeqCst);
        }
        let supervisor = Supervisor::default();
        supervisor.set_update_proxy_hook(hook);
        supervisor.remember_mixed_port(Some(7891));
        assert_eq!(PORT.load(Ordering::SeqCst), 7891);
        supervisor.remember_mixed_port(None);
        assert_eq!(PORT.load(Ordering::SeqCst), 0);
        if !pid_file_alive(None) {
            assert_eq!(supervisor.update_download_port(), None);
        }
    }

    #[test]
    fn wanted_but_missing_core_requires_reconnect() {
        let strategy = Strategy::default();
        assert!(needs_reconnect(
            false,
            true,
            strategy.tun,
            strategy.system_extension,
            None,
            &strategy,
        ));
        assert!(!needs_reconnect(
            false,
            false,
            strategy.tun,
            strategy.system_extension,
            None,
            &strategy,
        ));
    }

    #[test]
    fn bundled_app_mihomo_is_ours() {
        assert!(is_our_mihomo_exe(Path::new(
            "/Applications/myproxy.app/Contents/MacOS/mihomo"
        )));
        assert!(!is_our_mihomo_exe(Path::new("/opt/homebrew/bin/mihomo")));
        assert!(!is_our_mihomo_exe(Path::new(
            "/Applications/myproxy.app/Contents/MacOS/myproxy"
        )));
    }

    #[test]
    fn mihomo_with_our_data_dir_is_ours_even_without_exe() {
        let data_dir = Path::new("/Users/me/Library/Application Support/myproxy");
        let ours = "/Applications/myproxy.app/Contents/MacOS/mihomo -d /Users/me/Library/Application Support/myproxy -f /Users/me/Library/Application Support/myproxy/runtime.yaml";
        assert!(is_mihomo_command_for(ours, data_dir));
        assert!(is_mihomo_command_for(
            "/tmp/old.app/Contents/MacOS/mihomo -d /Users/me/Library/Application Support/myproxy",
            data_dir
        ));
        assert!(!is_mihomo_command_for(
            "/opt/homebrew/bin/mihomo -d /Users/me/.config/mihomo",
            data_dir
        ));
        assert!(!is_mihomo_command_for(
            "/opt/homebrew/bin/mihomo -d /Users/me/Library/Application Support/myproxy-other",
            data_dir
        ));
        assert!(!is_mihomo_command_for(
            "/Applications/myproxy.app/Contents/MacOS/myproxy -d /Users/me/Library/Application Support/myproxy",
            data_dir
        ));
        assert!(!is_mihomo_command_for(
            "/Applications/myproxy.app/Contents/MacOS/mihomo -f /tmp/runtime.yaml",
            data_dir
        ));
    }

    #[test]
    fn owned_listen_ports_cover_mixed_controller_ne_and_dns() {
        let ports = owned_listen_ports(7891);
        assert_eq!(ports[0], 7891);
        assert_eq!(ports[1], crate::endpoints::network_extension_socks_port(7891));
        assert_eq!(ports[2], crate::endpoints::controller_port(7891));
        assert_eq!(ports[3], crate::endpoints::DNS_LISTEN_PORT);
    }

    #[test]
    fn empty_supervisor_must_respawn_even_if_pid_file_looks_running() {
        let strategy = Strategy {
            mixed_port: 7891,
            system_extension: true,
            ..Strategy::default()
        };
        assert!(must_respawn_core(
            false,
            true,
            false,
            true,
            Some(7891),
            &strategy,
        ));
        assert!(!must_respawn_core(
            true,
            true,
            false,
            true,
            Some(7891),
            &strategy,
        ));
    }

    #[test]
    fn unknown_pid_does_not_own_listen_ports() {
        assert!(!pid_owns_tcp_listen(1, 7891));
        assert!(!pid_owns_dns(1));
    }

    #[test]
    fn adaptive_health_delay_backs_off_when_steady_and_snaps_back_on_error() {
        assert_eq!(
            compute_health_delay(false, false, false, 0, 0, false),
            HEALTH_DISCONNECTED_INTERVAL
        );
        assert_eq!(
            compute_health_delay(true, true, true, 0, 10, false),
            HEALTH_INTERVAL
        );
        assert_eq!(
            compute_health_delay(true, false, false, 0, 10, false),
            HEALTH_INTERVAL
        );
        assert_eq!(
            compute_health_delay(true, false, true, 1, 10, false),
            HEALTH_INTERVAL
        );
        assert_eq!(
            compute_health_delay(true, false, true, 0, 10, true),
            HEALTH_VISIBLE_STEADY_INTERVAL
        );
        assert_eq!(
            compute_health_delay(true, false, true, 0, 0, false),
            Duration::from_secs(3)
        );
        assert_eq!(
            compute_health_delay(true, false, true, 0, 2, false),
            Duration::from_secs(6)
        );
        assert_eq!(
            compute_health_delay(true, false, true, 0, 4, false),
            HEALTH_BG_MAX_INTERVAL
        );
    }

    #[test]
    fn lite_health_delay_sleeps_indefinitely_when_disconnected_and_backs_off_to_30s() {
        assert_eq!(
            compute_lite_health_delay(false, false, false, 0, 0, false),
            None
        );
        assert_eq!(
            compute_lite_health_delay(true, true, true, 0, 10, false),
            Some(HEALTH_INTERVAL)
        );
        assert_eq!(
            compute_lite_health_delay(true, false, false, 0, 10, false),
            Some(HEALTH_INTERVAL)
        );
        assert_eq!(
            compute_lite_health_delay(true, false, true, 1, 10, false),
            Some(HEALTH_INTERVAL)
        );
        assert_eq!(
            compute_lite_health_delay(true, false, true, 0, 10, true),
            Some(HEALTH_VISIBLE_STEADY_INTERVAL)
        );
        assert_eq!(
            compute_lite_health_delay(true, false, true, 0, 4, false),
            Some(HEALTH_BG_MAX_INTERVAL)
        );
        assert_eq!(
            compute_lite_health_delay(true, false, true, 0, 6, false),
            Some(HEALTH_LITE_STEADY_INTERVAL)
        );
    }
}

fn ensure_tun_privileges(bin: &Path) -> Result<()> {
    if mihomo_has_tun_privs(bin) {
        log::info("supervisor", "mihomo already setuid root");
        return Ok(());
    }
    #[cfg(not(target_os = "macos"))]
    {
        bail!("TUN needs a setuid-root mihomo binary at {}", bin.display());
    }
    #[cfg(target_os = "macos")]
    {
        let quoted = sh_single_quote(bin);
        let shell = format!("chown root:admin {quoted} && chmod 4755 {quoted}");
        log::info("supervisor", "asking for administrator to setuid mihomo");
        let status = Command::new("osascript")
            .arg("-e")
            .arg(format!(
                "do shell script {} with administrator privileges",
                applescript_string(&shell)
            ))
            .stdout(std::io::stderr())
            .status()
            .context("osascript")?;
        if !status.success() || !mihomo_has_tun_privs(bin) {
            bail!(
                "TUN needs an administrator password once to mark {} setuid root",
                bin.display()
            );
        }
        log::info("supervisor", "mihomo is setuid root");
        Ok(())
    }
}

fn mihomo_command(bin: &Path) -> Result<Command> {
    let mut command = Command::new(bin);
    command.arg("-d").arg(paths::data_dir()?);
    if std::env::var_os("GOMEMLIMIT").is_none() {
        command.env("GOMEMLIMIT", DEFAULT_MIHOMO_GOMEMLIMIT);
    }
    Ok(command)
}

fn mihomo_has_tun_privs(bin: &Path) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        fs::metadata(bin)
            .map(|meta| meta.uid() == 0 && meta.mode() & 0o4000 != 0)
            .unwrap_or(false)
    }
    #[cfg(not(unix))]
    {
        let _ = bin;
        false
    }
}

fn sh_single_quote(path: &Path) -> String {
    format!("'{}'", path.display().to_string().replace('\'', "'\\''"))
}

fn applescript_string(value: &str) -> String {
    format!("\"{}\"", value.replace('\\', "\\\\").replace('"', "\\\""))
}
