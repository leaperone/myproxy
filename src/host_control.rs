//! Runtime commands run in the signed, long-lived application. A bundled CLI
//! has neither the app's Network Extension entitlements nor its live session.
use std::collections::HashMap;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};

use crate::catalog::Catalog;
use crate::network_extension::{self, DnsPhase, Phase, RuntimeStatus};
use crate::strategy::Strategy;
use crate::supervisor::{CoreHealth, OperationState, RuntimeIdentity, Supervisor};
use crate::tailscale::TailscaleState;
use crate::updates::UpdateChannel;

#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
pub enum Request {
    Status,
    /// Status plus the System Extension's recent flows, for `diag`.
    Diagnose,
    Apply { refresh: bool },
    Connect,
    Disconnect,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct AppliedCatalog {
    pub nodes: usize,
    pub excluded: usize,
    pub filter_excluded: usize,
    pub fetch_failures: usize,
    pub refresh_warnings: Vec<String>,
}

impl From<&Catalog> for AppliedCatalog {
    fn from(catalog: &Catalog) -> Self {
        Self {
            nodes: catalog.nodes.len(),
            excluded: catalog.excluded.len(),
            filter_excluded: catalog.filter_excluded_count(),
            fetch_failures: catalog.fetch_failure_count(),
            refresh_warnings: catalog.refresh_warnings(),
        }
    }
}

#[derive(Debug, Serialize, Deserialize)]
pub struct Snapshot {
    pub operation: OperationState,
    pub runtime: Option<RuntimeIdentity>,
    pub controller_ready: bool,
    #[serde(default)]
    pub core_health: crate::supervisor::CoreHealth,
    pub extension: RuntimeStatus,
    #[serde(default)]
    pub extension_warnings: Vec<String>,
    pub extension_required: bool,
    pub catalog: Option<AppliedCatalog>,
    #[serde(default)]
    pub recent_flows: Vec<String>,
}

impl Request {
    fn reads_only(&self) -> bool {
        matches!(self, Self::Status | Self::Diagnose)
    }
}

/// Bundled macOS clients must never fall back to executing NE calls themselves.
pub fn request(request: Request) -> Result<Snapshot> {
    #[cfg(target_os = "macos")]
    {
        if crate::login_item::is_bundled() {
            return transport::request(request);
        }
        // An unbundled developer CLI cannot prove that the signed app released
        // DNS. Its synthetic Unbundled status must not authorize killing that core.
        let uses_extension = Strategy::load().is_ok_and(|strategy| strategy.system_extension)
            || Supervisor::shared()
                .applied_strategy()
                .is_some_and(|strategy| strategy.system_extension);
        if uses_extension {
            if request.reads_only() {
                let supervisor = Supervisor::shared();
                let health = supervisor.last_health();
                return Ok(snapshot(&supervisor, health, host_unavailable()));
            }
            bail!("System Extension control requires the myproxyctl bundled with the signed app");
        }
    }
    execute(request)
}

/// Only the signed app can realize a System Extension intent, so an unbundled
/// macOS CLI may edit strategy but not turn System Extension on.
pub fn refuse_unbundled_extension_enable(next_enables: bool) -> Result<()> {
    if !cfg!(target_os = "macos") || crate::login_item::is_bundled() {
        return Ok(());
    }
    let saved = Strategy::load().is_ok_and(|strategy| strategy.system_extension);
    if turns_on_extension(saved, next_enables) {
        bail!("Turning on System Extension requires the myproxyctl bundled with the signed app");
    }
    Ok(())
}

fn turns_on_extension(saved: bool, next: bool) -> bool {
    next && !saved
}

#[cfg(target_os = "macos")]
fn host_unavailable() -> RuntimeStatus {
    RuntimeStatus {
        phase: Phase::Disabled,
        dns_phase: DnsPhase::Unknown,
        observed: false,
        desired_revision: 0,
        applied_revision: None,
        message: Some("myproxy Host is unavailable; use the bundled CLI and open the updated app to read System Extension/DNS status".into()),
        dns_message: None,
        capture_enabled: false,
        fail_open: true,
    }
}

fn execute(request: Request) -> Result<Snapshot> {
    let strategy = if matches!(request, Request::Disconnect) {
        Strategy::load().unwrap_or_default()
    } else {
        Strategy::load()?
    };
    let supervisor = Supervisor::shared();
    supervisor.adopt_running(strategy.tun, strategy.system_extension, strategy.mixed_port);
    let catalog = match request {
        Request::Status | Request::Diagnose => None,
        Request::Apply { refresh } => Some(AppliedCatalog::from(&if refresh {
            supervisor.apply(&strategy)?
        } else {
            supervisor.apply_cached(&strategy)?
        })),
        Request::Connect => {
            supervisor.connect(&strategy)?;
            None
        }
        Request::Disconnect => {
            supervisor.disconnect()?;
            None
        }
    };
    let extension = if request.reads_only() {
        network_extension::status()
    } else {
        // The app owns approval and activation after the client exits. Do not
        // cancel a submitted operation just because this reply reaches a deadline.
        let deadline = Instant::now() + Duration::from_secs(30);
        loop {
            let status = network_extension::status();
            let pending = !status.observed
                || status.is_pending()
                || (status.phase == Phase::Running
                    && matches!(status.dns_phase, DnsPhase::Waiting | DnsPhase::Unknown));
            if !pending || Instant::now() >= deadline {
                break status;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
    };
    let core_health = if request.reads_only() {
        supervisor.inspect()
    } else {
        supervisor.last_health()
    };
    let mut snapshot = snapshot(&supervisor, core_health, extension);
    snapshot.catalog = catalog;
    // The applied strategy decides whether the extension runs; the saved one
    // may not be applied yet.
    let extension_in_use = strategy.system_extension
        || supervisor
            .applied_strategy()
            .is_some_and(|applied| applied.system_extension);
    if matches!(request, Request::Diagnose) && extension_in_use {
        snapshot.recent_flows = network_extension::recent_flows();
    }
    if !request.reads_only()
        && (snapshot.operation.is_busy()
            || (matches!(request, Request::Connect) && snapshot.runtime.is_none())
            || (matches!(request, Request::Disconnect) && snapshot.runtime.is_some()))
    {
        bail!("Runtime changed during the command; check status before retrying");
    }
    Ok(snapshot)
}

fn snapshot(
    supervisor: &Supervisor,
    core_health: crate::supervisor::CoreHealth,
    extension: RuntimeStatus,
) -> Snapshot {
    let runtime = supervisor.runtime_identity();
    let extension_required = runtime.is_some()
        && supervisor
            .applied_strategy()
            .is_some_and(|strategy| strategy.system_extension);
    Snapshot {
        operation: supervisor.operation_state(),
        controller_ready: runtime
            .is_some_and(|identity| crate::controller::ready(identity.mixed_port).is_ok()),
        core_health,
        extension_warnings: extension.consistency_warnings(extension_required),
        extension_required,
        runtime,
        extension,
        catalog: None,
        recent_flows: Vec::new(),
    }
}

pub fn check_outcome(snapshot: &Snapshot) -> Result<()> {
    let status = &snapshot.extension;
    if !status.observed {
        bail!("System Extension/DNS status is not confirmed; check status in myproxy");
    }
    if status.phase == Phase::Failed || status.dns_phase == DnsPhase::Failed {
        bail!(
            "System Extension/DNS failed: {}",
            status
                .message
                .as_deref()
                .or(status.dns_message.as_deref())
                .unwrap_or("check status in myproxy")
        );
    }
    if snapshot.extension_required
        && (status.phase != Phase::Running || status.dns_phase != DnsPhase::Running)
    {
        bail!("System Extension/DNS is not ready; complete setup or check status in myproxy");
    }
    Ok(())
}

/// Host-level hooks registered by the long-lived app process so `--ui-window`
/// and duplicate launches can delegate window, Sparkle, and termination actions
/// to the single Host without owning a second runtime or updater.
#[derive(Clone)]
pub struct HostActions {
    pub open_window: Arc<dyn Fn() + Send + Sync>,
    pub check_updates: Arc<dyn Fn() + Send + Sync>,
    pub set_update_channel: Arc<dyn Fn(UpdateChannel) + Send + Sync>,
    pub on_shutdown_succeeded: Arc<dyn Fn() + Send + Sync>,
}

static HOST_ACTIONS: OnceLock<Mutex<Option<HostActions>>> = OnceLock::new();

pub fn set_host_actions(actions: HostActions) {
    if let Ok(mut slot) = HOST_ACTIONS.get_or_init(|| Mutex::new(None)).lock() {
        *slot = Some(actions);
    }
}

fn host_actions() -> Option<HostActions> {
    HOST_ACTIONS
        .get()
        .and_then(|lock| lock.lock().ok())
        .and_then(|slot| slot.clone())
}

#[derive(Debug, Serialize, Deserialize)]
pub enum UiRequest {
    Snapshot {
        observe: bool,
    },
    Apply {
        strategy: Box<Strategy>,
        refresh: bool,
    },
    Connect {
        strategy: Box<Strategy>,
    },
    Disconnect,
    SelectProxy {
        identity: RuntimeIdentity,
        group: String,
        node: String,
    },
    CloseConnection {
        identity: RuntimeIdentity,
        id: Option<String>,
    },
    ActivityPorts {
        system_extension: bool,
        ports: Vec<u16>,
    },
    SetUiVisible {
        visible: bool,
    },
    OpenWindow,
    SetUpdateChannel {
        channel: UpdateChannel,
    },
    CheckForUpdates,
    SyncLoginItem {
        enabled: bool,
    },
    OpenLoginItemsSettings,
    Shutdown,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct UiStateSnapshot {
    pub busy: bool,
    pub local_operation: Option<OperationState>,
    pub operation: OperationState,
    pub runtime: Option<RuntimeIdentity>,
    pub health: CoreHealth,
    pub wanted: bool,
    pub applied: Option<Strategy>,
    pub extension: RuntimeStatus,
    pub tailscale: TailscaleState,
}

#[derive(Debug, Serialize, Deserialize)]
pub enum UiResponse {
    Ack,
    Snapshot(Box<UiStateSnapshot>),
    ActivityPorts(HashMap<u16, network_extension::ActivityProcess>),
}

pub fn capture_ui_snapshot(observe: bool) -> UiStateSnapshot {
    let supervisor = Supervisor::shared();
    let local_operation = Supervisor::local_operation_state();
    let ext_busy = supervisor.is_busy();
    let health = if observe && local_operation.is_none() && !ext_busy {
        supervisor.observe()
    } else {
        supervisor.last_health()
    };
    UiStateSnapshot {
        busy: local_operation.is_some() || ext_busy,
        local_operation,
        operation: supervisor.operation_state(),
        runtime: supervisor.runtime_identity(),
        health,
        wanted: supervisor.wanted(),
        applied: supervisor.applied_strategy(),
        extension: network_extension::status(),
        tailscale: crate::tailscale::state(),
    }
}

fn execute_ui(request: UiRequest) -> Result<(UiResponse, Option<Arc<dyn Fn() + Send + Sync>>)> {
    let supervisor = Supervisor::shared();
    match request {
        UiRequest::Snapshot { observe } => {
            Ok((UiResponse::Snapshot(Box::new(capture_ui_snapshot(observe))), None))
        }
        UiRequest::Apply { strategy, refresh } => {
            if refresh {
                supervisor.apply(&strategy)?;
            } else {
                supervisor.apply_cached(&strategy)?;
            }
            Ok((UiResponse::Ack, None))
        }
        UiRequest::Connect { strategy } => {
            supervisor.connect(&strategy)?;
            Ok((UiResponse::Ack, None))
        }
        UiRequest::Disconnect => {
            supervisor.disconnect()?;
            Ok((UiResponse::Ack, None))
        }
        UiRequest::SelectProxy {
            identity,
            group,
            node,
        } => {
            supervisor.select_proxy(identity, &group, &node)?;
            Ok((UiResponse::Ack, None))
        }
        UiRequest::CloseConnection { identity, id } => {
            match id {
                Some(id) => supervisor.close_one(identity, &id)?,
                None => supervisor.close_all(identity)?,
            }
            Ok((UiResponse::Ack, None))
        }
        UiRequest::ActivityPorts {
            system_extension,
            ports,
        } => Ok((
            UiResponse::ActivityPorts(network_extension::lookup_activity_processes(
                system_extension,
                &ports,
            )),
            None,
        )),
        UiRequest::SetUiVisible { visible } => {
            Supervisor::set_ui_visible(visible);
            if !visible {
                network_extension::clear_activity_port_cache();
            }
            Ok((UiResponse::Ack, None))
        }
        UiRequest::OpenWindow => {
            if let Some(actions) = host_actions() {
                (actions.open_window)();
            }
            Ok((UiResponse::Ack, None))
        }
        UiRequest::SetUpdateChannel { channel } => {
            if let Some(actions) = host_actions() {
                (actions.set_update_channel)(channel);
            }
            Ok((UiResponse::Ack, None))
        }
        UiRequest::CheckForUpdates => {
            if let Some(actions) = host_actions() {
                (actions.check_updates)();
            }
            Ok((UiResponse::Ack, None))
        }
        UiRequest::SyncLoginItem { enabled } => {
            crate::login_item::sync(enabled)?;
            Ok((UiResponse::Ack, None))
        }
        UiRequest::OpenLoginItemsSettings => {
            network_extension::open_login_items_settings()?;
            Ok((UiResponse::Ack, None))
        }
        UiRequest::Shutdown => {
            supervisor.shutdown()?;
            let post_reply = host_actions().map(|actions| actions.on_shutdown_succeeded);
            Ok((UiResponse::Ack, post_reply))
        }
    }
}

/// Sends a v2 UI RPC request to the running macOS Host over the private control socket.
pub fn ui_request(request: UiRequest) -> Result<UiResponse> {
    #[cfg(target_os = "macos")]
    {
        transport::ui_request(request)
    }
    #[cfg(not(target_os = "macos"))]
    {
        let (response, post_reply) = execute_ui(request)?;
        if let Some(cb) = post_reply {
            cb();
        }
        Ok(response)
    }
}

/// Best-effort signal to an already-running Host to open or focus its UI window.
pub fn request_open_window() -> bool {
    #[cfg(target_os = "macos")]
    {
        matches!(transport::ui_request(UiRequest::OpenWindow), Ok(UiResponse::Ack))
    }
    #[cfg(not(target_os = "macos"))]
    {
        false
    }
}

/// Called once by the Host after acquiring its instance lock and starting its
/// event loop. Runtime work stays off the GUI thread.
pub fn start() -> Result<()> {
    #[cfg(target_os = "macos")]
    {
        transport::start()?;
    }
    crate::traffic::collector::start();
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unbundled_cli_may_edit_but_not_enable_extension() {
        assert!(turns_on_extension(false, true));
        assert!(!turns_on_extension(true, true));
        assert!(!turns_on_extension(true, false));
        assert!(!turns_on_extension(false, false));
    }

    #[test]
    fn core_ready_does_not_hide_unconfirmed_capture_or_dns() {
        let mut snapshot = Snapshot {
            operation: OperationState::Connected,
            runtime: Some(RuntimeIdentity {
                generation: 1,
                mixed_port: 7890,
                mixed_lan: false,
            }),
            controller_ready: true,
            core_health: crate::supervisor::CoreHealth::ready("Default"),
            extension_required: true,
            extension_warnings: vec![],
            catalog: None,
            recent_flows: Vec::new(),
            extension: RuntimeStatus {
                phase: Phase::Running,
                dns_phase: DnsPhase::Running,
                observed: true,
                desired_revision: 1,
                applied_revision: Some(1),
                message: None,
                dns_message: None,
                capture_enabled: true,
                fail_open: true,
            },
        };
        assert!(check_outcome(&snapshot).is_ok());
        for phase in [DnsPhase::Unknown, DnsPhase::Waiting, DnsPhase::Failed] {
            snapshot.extension.dns_phase = phase;
            assert!(check_outcome(&snapshot).is_err());
        }
        snapshot.extension.dns_phase = DnsPhase::Running;
        snapshot.extension.phase = Phase::WaitingApproval;
        assert!(check_outcome(&snapshot).is_err());
        snapshot.extension.phase = Phase::Running;
        snapshot.extension.observed = false;
        assert!(check_outcome(&snapshot).is_err());
    }
}

#[cfg(target_os = "macos")]
mod transport {
    use super::*;
    use std::fs;
    use std::io::{Read, Write};
    use std::os::fd::AsRawFd;
    use std::os::unix::fs::{DirBuilderExt, FileTypeExt, MetadataExt, PermissionsExt};
    use std::os::unix::net::{UnixListener, UnixStream};
    use std::path::PathBuf;

    const PROTOCOL: u32 = 1;
    const PROTOCOL_UI: u32 = 2;
    const MAX_FRAME: usize = 256 * 1024;
    const MAX_UI_FRAME: usize = 4 * 1024 * 1024;

    #[derive(Debug, Serialize, Deserialize)]
    struct Envelope {
        protocol: u32,
        bundle: PathBuf,
        request: Request,
    }

    #[derive(Debug, Serialize, Deserialize)]
    struct UiEnvelope {
        protocol: u32,
        bundle: PathBuf,
        request: UiRequest,
    }

    #[derive(Deserialize)]
    struct ProtocolPeek {
        protocol: u32,
    }

    fn bundle() -> Result<PathBuf> {
        crate::login_item::app_bundle_path()
            .context("Runtime control requires the installed myproxy app")?
            .canonicalize()
            .context("locate installed myproxy app")
    }

    /// Canonical app identity for the control socket: the `.app` bundle when
    /// running bundled (matching `myproxyctl` v1), or `current_exe` when
    /// running unbundled during local development/testing.
    fn host_identity() -> Result<PathBuf> {
        if let Some(app_bundle) = crate::login_item::app_bundle_path() {
            return app_bundle
                .canonicalize()
                .context("locate installed myproxy app");
        }
        std::env::current_exe()
            .context("locate current myproxy binary")?
            .canonicalize()
            .context("canonicalize current myproxy binary")
    }

    fn socket_path() -> Result<PathBuf> {
        let directory = crate::paths::data_dir()?.join("control");
        match fs::DirBuilder::new().mode(0o700).create(&directory) {
            Ok(()) => {}
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(error) => return Err(error).context("create runtime control directory"),
        }
        let metadata = fs::symlink_metadata(&directory)?;
        if !metadata.is_dir()
            || metadata.uid() != unsafe { libc::geteuid() }
            || metadata.permissions().mode() & 0o077 != 0
        {
            bail!("Runtime control directory must be owned by this user with mode 0700");
        }
        Ok(directory.join("host.sock"))
    }

    fn peer_is_current_user(stream: &UnixStream) -> Result<()> {
        let mut uid = 0;
        let mut gid = 0;
        let result = unsafe { libc::getpeereid(stream.as_raw_fd(), &mut uid, &mut gid) };
        if result != 0 || uid != unsafe { libc::geteuid() } {
            bail!("Runtime control peer does not belong to this user");
        }
        Ok(())
    }

    fn read_raw_frame(stream: &mut UnixStream, max_bytes: usize) -> Result<Vec<u8>> {
        let mut header = [0; 4];
        stream.read_exact(&mut header)?;
        let length = u32::from_be_bytes(header) as usize;
        if length > max_bytes {
            bail!("Runtime control message is too large");
        }
        let mut bytes = vec![0; length];
        stream.read_exact(&mut bytes)?;
        Ok(bytes)
    }

    fn read_frame<T: serde::de::DeserializeOwned>(stream: &mut UnixStream) -> Result<T> {
        let bytes = read_raw_frame(stream, MAX_FRAME)?;
        Ok(serde_json::from_slice(&bytes)?)
    }

    fn read_ui_frame<T: serde::de::DeserializeOwned>(stream: &mut UnixStream) -> Result<T> {
        let bytes = read_raw_frame(stream, MAX_UI_FRAME)?;
        Ok(serde_json::from_slice(&bytes)?)
    }

    fn write_frame_limit<T: Serialize>(
        stream: &mut UnixStream,
        value: &T,
        max_bytes: usize,
    ) -> Result<()> {
        let bytes = serde_json::to_vec(value)?;
        if bytes.len() > max_bytes {
            bail!("Runtime control message is too large");
        }
        stream.write_all(&(bytes.len() as u32).to_be_bytes())?;
        stream.write_all(&bytes)?;
        stream.flush()?;
        Ok(())
    }

    fn write_frame<T: Serialize>(stream: &mut UnixStream, value: &T) -> Result<()> {
        write_frame_limit(stream, value, MAX_FRAME)
    }

    fn write_ui_frame<T: Serialize>(stream: &mut UnixStream, value: &T) -> Result<()> {
        write_frame_limit(stream, value, MAX_UI_FRAME)
    }

    pub(super) fn ui_request(request: UiRequest) -> Result<UiResponse> {
        let path = socket_path()?;
        let mut stream = UnixStream::connect(&path)
            .context("myproxy Host is unavailable; reopen myproxy and retry")?;
        peer_is_current_user(&stream)?;
        let read_timeout = match request {
            UiRequest::Apply { .. } | UiRequest::Connect { .. } | UiRequest::Disconnect | UiRequest::Shutdown => {
                Duration::from_secs(120)
            }
            _ => Duration::from_secs(15),
        };
        stream.set_read_timeout(Some(read_timeout))?;
        stream.set_write_timeout(Some(Duration::from_secs(5)))?;
        write_ui_frame(
            &mut stream,
            &UiEnvelope {
                protocol: PROTOCOL_UI,
                bundle: host_identity()?,
                request,
            },
        )?;
        let response: std::result::Result<UiResponse, String> = read_ui_frame(&mut stream)
            .context("Host reply was not received; check status before retrying")?;
        response.map_err(anyhow::Error::msg)
    }

    pub(super) fn request(request: Request) -> Result<Snapshot> {
        let path = socket_path()?;
        let mut connection = UnixStream::connect(&path);
        if connection.is_err() && request.reads_only() {
            let supervisor = Supervisor::shared();
            let health = supervisor.last_health();
            return Ok(snapshot(&supervisor, health, host_unavailable()));
        }
        if connection.is_err() {
            let mut launch = std::process::Command::new("/usr/bin/open");
            launch.arg("-g").arg("-a").arg(bundle()?);
            if let Some(directory) = std::env::var_os("MYPROXY_DATA_DIR") {
                let mut assignment = std::ffi::OsString::from("MYPROXY_DATA_DIR=");
                assignment.push(directory);
                launch.arg("--env").arg(assignment);
            }
            if !launch
                .args(["--args", "--host-control"])
                .status()?
                .success()
            {
                bail!("Could not open myproxy; open the installed app and retry");
            }
            let deadline = Instant::now() + Duration::from_secs(10);
            while connection.is_err() && Instant::now() < deadline {
                std::thread::sleep(Duration::from_millis(100));
                connection = UnixStream::connect(&path);
            }
        }
        let mut stream =
            connection.context("myproxy Host is unavailable; open the updated app and retry")?;
        peer_is_current_user(&stream)?;
        stream.set_read_timeout(Some(Duration::from_secs(120)))?;
        stream.set_write_timeout(Some(Duration::from_secs(5)))?;
        write_frame(
            &mut stream,
            &Envelope {
                protocol: PROTOCOL,
                bundle: bundle()?,
                request,
            },
        )?;
        // Never replay a mutation after a lost reply: the Host may have applied it.
        let response: std::result::Result<Snapshot, String> = read_frame(&mut stream)
            .context("Host reply was not received; the operation may still be running; use status before retrying")?;
        response.map_err(anyhow::Error::msg)
    }

    pub(super) fn start() -> Result<()> {
        let path = socket_path()?;
        match fs::symlink_metadata(&path) {
            Ok(metadata)
                if metadata.file_type().is_socket()
                    && metadata.uid() == unsafe { libc::geteuid() } =>
            {
                fs::remove_file(&path)?;
            }
            Ok(_) => bail!("Runtime control socket path is occupied by another file"),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(error.into()),
        }
        let listener = UnixListener::bind(&path)?;
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600))?;
        let identity = host_identity()?;
        let bundled = crate::login_item::is_bundled();
        std::thread::Builder::new()
            .name("host-control".into())
            .spawn(move || {
                crate::process::set_thread_utility_qos();
                for connection in listener.incoming() {
                    let Ok(stream) = connection else { continue };
                    let identity = identity.clone();
                    // Status and cancellation must remain available during connect.
                    if let Err(error) = std::thread::Builder::new()
                        .name("host-command".into())
                        .spawn(move || {
                            if let Err(error) = serve_dispatch(
                                stream,
                                &identity,
                                bundled,
                                execute,
                                execute_ui,
                            ) {
                                crate::log::warn("host-control", format!("{error:#}"));
                            }
                        })
                    {
                        crate::log::error("host-control", format!("start command worker: {error}"));
                    }
                }
            })?;
        Ok(())
    }

    #[cfg(test)]
    fn serve(
        stream: UnixStream,
        bundle: &std::path::Path,
        handler: impl FnOnce(Request) -> Result<Snapshot>,
    ) -> Result<()> {
        serve_dispatch(stream, bundle, true, handler, |_| {
            bail!("unexpected UI request in v1 test")
        })
    }

    fn serve_dispatch(
        mut stream: UnixStream,
        identity: &std::path::Path,
        allow_v1: bool,
        v1_handler: impl FnOnce(Request) -> Result<Snapshot>,
        v2_handler: impl FnOnce(UiRequest) -> Result<(UiResponse, Option<Arc<dyn Fn() + Send + Sync>>)>,
    ) -> Result<()> {
        peer_is_current_user(&stream)?;
        stream.set_read_timeout(Some(Duration::from_secs(5)))?;
        stream.set_write_timeout(Some(Duration::from_secs(5)))?;
        let bytes = match read_raw_frame(&mut stream, MAX_UI_FRAME) {
            Ok(bytes) => bytes,
            Err(error) => {
                let err: std::result::Result<(), String> = Err(format!("{error:#}"));
                let _ = write_frame(&mut stream, &err);
                return Err(error);
            }
        };
        let protocol = serde_json::from_slice::<ProtocolPeek>(&bytes)
            .map(|peek| peek.protocol)
            .unwrap_or(0);
        if protocol == PROTOCOL_UI {
            let mut post_reply = None;
            let response = (|| {
                let envelope: UiEnvelope = serde_json::from_slice(&bytes)?;
                if envelope.bundle != identity {
                    bail!("Runtime control app differs; reopen myproxy");
                }
                let (reply, hook) = v2_handler(envelope.request)?;
                post_reply = hook;
                Ok(reply)
            })()
            .map_err(|error: anyhow::Error| format!("{error:#}"));
            let write_result = write_ui_frame(&mut stream, &response);
            if write_result.is_ok() && response.is_ok() {
                if let Some(cb) = post_reply {
                    cb();
                }
            }
            return write_result;
        }

        let response = (|| {
            if bytes.len() > MAX_FRAME {
                bail!("Runtime control message is too large");
            }
            if !allow_v1 || protocol != PROTOCOL {
                bail!(
                    "Runtime control version or app differs; reopen the app that supplied this CLI"
                );
            }
            let envelope: Envelope = serde_json::from_slice(&bytes)?;
            if envelope.bundle != identity {
                bail!(
                    "Runtime control version or app differs; reopen the app that supplied this CLI"
                );
            }
            v1_handler(envelope.request)
        })()
        .map_err(|error| format!("{error:#}"));
        write_frame(&mut stream, &response)
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn wrong_bundle_does_not_execute_a_command() {
            let (mut client, server) = UnixStream::pair().unwrap();
            let worker = std::thread::spawn(move || {
                serve(server, std::path::Path::new("/right.app"), |_| {
                    panic!("must not execute")
                })
            });
            write_frame(
                &mut client,
                &Envelope {
                    protocol: PROTOCOL,
                    bundle: "/wrong.app".into(),
                    request: Request::Disconnect,
                },
            )
            .unwrap();
            let response: std::result::Result<Snapshot, String> = read_frame(&mut client).unwrap();
            assert!(response.unwrap_err().contains("app differs"));
            worker.join().unwrap().unwrap();
        }

        #[test]
        fn command_failure_is_returned_without_replay() {
            let (mut client, server) = UnixStream::pair().unwrap();
            let worker = std::thread::spawn(move || {
                serve(server, std::path::Path::new("/myproxy.app"), |request| {
                    assert!(matches!(request, Request::Apply { refresh: true }));
                    bail!("DNS disable unconfirmed; core retained")
                })
            });
            write_frame(
                &mut client,
                &Envelope {
                    protocol: PROTOCOL,
                    bundle: "/myproxy.app".into(),
                    request: Request::Apply { refresh: true },
                },
            )
            .unwrap();
            let response: std::result::Result<Snapshot, String> = read_frame(&mut client).unwrap();
            assert_eq!(
                response.unwrap_err(),
                "DNS disable unconfirmed; core retained"
            );
            worker.join().unwrap().unwrap();
        }

        #[test]
        fn oversized_frame_is_rejected_before_reading_the_body() {
            let (mut client, mut server) = UnixStream::pair().unwrap();
            client
                .write_all(&((MAX_FRAME + 1) as u32).to_be_bytes())
                .unwrap();
            assert!(read_frame::<Envelope>(&mut server)
                .unwrap_err()
                .to_string()
                .contains("too large"));
        }

        #[test]
        fn ui_v2_rejects_wrong_identity() {
            let (mut client, server) = UnixStream::pair().unwrap();
            let worker = std::thread::spawn(move || {
                serve_dispatch(
                    server,
                    std::path::Path::new("/right/myproxy"),
                    false,
                    |_| panic!("must not hit v1"),
                    |_| panic!("must not execute v2"),
                )
            });
            write_ui_frame(
                &mut client,
                &UiEnvelope {
                    protocol: PROTOCOL_UI,
                    bundle: "/wrong/myproxy".into(),
                    request: UiRequest::OpenWindow,
                },
            )
            .unwrap();
            let response: std::result::Result<UiResponse, String> =
                read_ui_frame(&mut client).unwrap();
            assert!(response.unwrap_err().contains("app differs"));
            worker.join().unwrap().unwrap();
        }

        #[test]
        fn ui_v2_shutdown_runs_post_reply_hook_only_on_success() {
            use std::sync::atomic::{AtomicBool, Ordering};

            // Failure case: hook must NOT run.
            let called = Arc::new(AtomicBool::new(false));
            let called_fail = Arc::clone(&called);
            let (mut client, server) = UnixStream::pair().unwrap();
            let worker = std::thread::spawn(move || {
                serve_dispatch(
                    server,
                    std::path::Path::new("/myproxy.app"),
                    true,
                    |_| panic!("must not hit v1"),
                    move |req| {
                        assert!(matches!(req, UiRequest::Shutdown));
                        let _ = &called_fail;
                        bail!("DNS disable unconfirmed")
                    },
                )
            });
            write_ui_frame(
                &mut client,
                &UiEnvelope {
                    protocol: PROTOCOL_UI,
                    bundle: "/myproxy.app".into(),
                    request: UiRequest::Shutdown,
                },
            )
            .unwrap();
            let response: std::result::Result<UiResponse, String> =
                read_ui_frame(&mut client).unwrap();
            assert_eq!(response.unwrap_err(), "DNS disable unconfirmed");
            worker.join().unwrap().unwrap();
            assert!(!called.load(Ordering::Acquire));

            // Success case: client receives Ack and post-reply hook fires.
            let called_ok = Arc::clone(&called);
            let (mut client, server) = UnixStream::pair().unwrap();
            let worker = std::thread::spawn(move || {
                serve_dispatch(
                    server,
                    std::path::Path::new("/myproxy.app"),
                    true,
                    |_| panic!("must not hit v1"),
                    move |req| {
                        assert!(matches!(req, UiRequest::Shutdown));
                        let flag = Arc::clone(&called_ok);
                        Ok((
                            UiResponse::Ack,
                            Some(Arc::new(move || flag.store(true, Ordering::Release))),
                        ))
                    },
                )
            });
            write_ui_frame(
                &mut client,
                &UiEnvelope {
                    protocol: PROTOCOL_UI,
                    bundle: "/myproxy.app".into(),
                    request: UiRequest::Shutdown,
                },
            )
            .unwrap();
            let response: std::result::Result<UiResponse, String> =
                read_ui_frame(&mut client).unwrap();
            assert!(matches!(response, Ok(UiResponse::Ack)));
            worker.join().unwrap().unwrap();
            assert!(called.load(Ordering::Acquire));
        }
    }
}
