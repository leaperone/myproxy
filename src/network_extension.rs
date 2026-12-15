use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use anyhow::{bail, Result};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::strategy::via_target;
use crate::gfw;
use crate::log;
use crate::login_item;
use crate::strategy::{InboundMode, Strategy};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EnableRequest {
    pub revision: u64,
    pub operation_revision: u64,
    pub socks_port: u16,
    pub username: String,
    pub password: String,
    pub process_rules: Vec<ProcessRule>,
    pub dest_rules: Vec<DestRule>,
    pub gfw_domains: Vec<String>,
    pub group_ports: Vec<GroupPort>,
    #[serde(default)]
    pub gfw_ports: Vec<GroupPort>,
    #[serde(default)]
    pub dns_resolvers: Vec<String>,
    #[serde(default)]
    pub capture_private_networks: bool,
    /// Puts the embedded Tailscale node's destinations ahead of user rules.
    #[serde(default)]
    pub tailnet: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProcessRule {
    pub order: u64,
    pub pattern: String,
    pub via: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DestRule {
    pub order: u64,
    pub kind: String,
    pub value: String,
    pub via: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GroupPort {
    pub name: String,
    pub port: u16,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct CaptureFace {
    socks_port: u16,
    process_rules: Vec<ProcessRule>,
    dest_rules: Vec<DestRule>,
    gfw_domains: Vec<String>,
    group_ports: Vec<GroupPort>,
    gfw_ports: Vec<GroupPort>,
    tailnet: bool,
}

#[derive(Clone)]
struct Session {
    revision: u64,
    username: String,
    password: String,
    socks_port: u16,
    group_ports: BTreeMap<String, u16>,
    next_port: u16,
    last_face: Option<Arc<CaptureFace>>,
}

impl Session {
    fn prune_ports(&mut self, running: Option<&EnableRequest>) {
        // A newer candidate may already own ports while the observer checks the old runtime.
        if let Some(request) = running {
            if request.revision != self.revision || request.username != self.username {
                return;
            }
        }
        let Some(face) = &self.last_face else {
            return;
        };
        if face.socks_port != self.socks_port {
            return;
        }
        if self.group_ports.len() > face.group_ports.len() + face.gfw_ports.len() {
            self.group_ports = face
                .group_ports
                .iter()
                .chain(&face.gfw_ports)
                .map(|entry| (entry.name.clone(), entry.port))
                .collect();
        }
    }
}

pub(crate) fn prune_listener_ports(running: Option<&EnableRequest>) {
    if let Some(session) = SESSION.lock().expect("ne session").as_mut() {
        session.prune_ports(running);
    }
}

static SESSION: Mutex<Option<Session>> = Mutex::new(None);
static OPERATION_REVISION: AtomicU64 = AtomicU64::new(0);
static LAST_SUBMITTED: Mutex<Option<EnableRequest>> = Mutex::new(None);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum Phase {
    Unsupported,
    Unbundled,
    Disabled,
    Requesting,
    WaitingApproval,
    RequiresReboot,
    Running,
    Stopping,
    Failed,
}

impl Phase {
    pub fn label(self) -> &'static str {
        match self {
            Self::Unsupported => "当前系统不支持",
            Self::Unbundled => "需要已签名应用",
            Self::Disabled => "已关闭",
            Self::Requesting => "正在启用",
            Self::WaitingApproval => "等待系统授权",
            Self::RequiresReboot => "需要重启系统",
            Self::Running => "正在运行",
            Self::Stopping => "正在关闭",
            Self::Failed => "接管失败",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum DnsPhase {
    Unknown,
    Disabled,
    Waiting,
    Running,
    Stopping,
    Failed,
}

impl DnsPhase {
    pub fn label(self) -> &'static str {
        match self {
            Self::Unknown => "状态未知",
            Self::Disabled => "已关闭",
            Self::Waiting => "等待运行报告",
            Self::Running => "正在运行",
            Self::Stopping => "正在关闭",
            Self::Failed => "DNS 不可用",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RuntimeStatus {
    pub phase: Phase,
    pub dns_phase: DnsPhase,
    #[serde(default)]
    pub observed: bool,
    pub desired_revision: u64,
    pub applied_revision: Option<u64>,
    pub message: Option<String>,
    pub dns_message: Option<String>,
    #[serde(default)]
    pub capture_enabled: bool,
    #[serde(default = "default_fail_open")]
    pub fail_open: bool,
}

fn default_fail_open() -> bool {
    true
}

impl RuntimeStatus {
    pub fn phase_label(&self) -> &'static str {
        if self.observed {
            self.phase.label()
        } else {
            "状态未知"
        }
    }

    pub fn dns_label(&self) -> &'static str {
        if self.observed {
            self.dns_phase.label()
        } else {
            "状态未知"
        }
    }

    pub fn is_pending(&self) -> bool {
        matches!(self.phase, Phase::Requesting | Phase::Stopping)
    }

    /// Report contradictory or incomplete runtime observations so callers do
    /// not mistake a stale provider reply for a healthy capture session.
    pub fn consistency_warnings(&self, required: bool) -> Vec<String> {
        let mut warnings = Vec::new();
        if !self.observed {
            warnings.push("系统接管状态未观测到，不能证明已启用或已关闭".into());
            return warnings;
        }
        if self.capture_enabled && self.phase != Phase::Running {
            warnings.push(format!(
                "captureEnabled=true，但系统接管 phase={}；运行状态与捕获标志不一致",
                self.phase.label()
            ));
        }
        if self.phase == Phase::Running && self.dns_phase != DnsPhase::Running {
            warnings.push(format!(
                "系统接管正在运行，但 DNS phase={}；系统 DNS 可能未被接管",
                self.dns_phase.label()
            ));
        }
        if self.phase == Phase::Running && !self.capture_enabled {
            warnings.push("系统接管报告正在运行，但 captureEnabled=false".into());
        }
        if required && (self.phase != Phase::Running || self.dns_phase != DnsPhase::Running) {
            warnings.push("配置要求系统接管，但捕获或 DNS 尚未就绪".into());
        }
        if self
            .applied_revision
            .is_some_and(|revision| revision != self.desired_revision)
        {
            warnings.push(format!(
                "系统接管 revision 未同步：desired={} applied={:?}",
                self.desired_revision, self.applied_revision
            ));
        }
        warnings
    }

    pub fn is_running_for(&self, revision: u64) -> bool {
        self.observed
            && self.phase == Phase::Running
            && self.dns_phase == DnsPhase::Running
            && self.capture_enabled
            && self.desired_revision == revision
            && self.applied_revision == Some(revision)
    }
}

fn unavailable_status() -> RuntimeStatus {
    RuntimeStatus {
        phase: if cfg!(target_os = "macos") {
            Phase::Unbundled
        } else {
            Phase::Unsupported
        },
        dns_phase: DnsPhase::Unknown,
        observed: true,
        desired_revision: 0,
        applied_revision: None,
        message: None,
        dns_message: None,
        capture_enabled: false,
        fail_open: true,
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActivityProcess {
    pub display: String,
    pub matcher: String,
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct ActivityBatch {
    #[serde(default)]
    entries: Vec<ActivityEntry>,
    #[serde(default)]
    next_cursor: u64,
    #[serde(default)]
    has_more: bool,
    #[serde(default = "default_true")]
    ok: bool,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct ActivityEntry {
    relay_local_port: u16,
    process: String,
    matcher: String,
    relay_state: String,
}

fn joinable_relay_state(state: &str) -> bool {
    matches!(
        state,
        "connecting" | "ready" | "relaying" | "completed"
    )
}

/// The System Extension's most recent flows, one formatted line each, newest
/// last. Empty outside the signed app, which alone may talk to the provider.
pub fn recent_flows() -> Vec<String> {
    #[cfg(target_os = "macos")]
    if login_item::is_bundled() {
        let value = unsafe { ffi::myproxy_ne_recent_flows(RECENT_FLOWS) };
        return take_error(value)
            .and_then(|json| serde_json::from_str(&json).ok())
            .unwrap_or_default();
    }
    Vec::new()
}

#[cfg(target_os = "macos")]
const RECENT_FLOWS: u32 = 300;

#[cfg(target_os = "macos")]
mod activity_port_cache {
    use super::ActivityProcess;
    use std::collections::{HashMap, VecDeque};
    use std::sync::{Mutex, OnceLock};

    pub(super) const MAX_CACHED_PORTS: usize = 2_000;

    pub(super) struct Cache {
        pub cursor: u64,
        pub tick: u64,
        pub ports: HashMap<u16, (ActivityProcess, u64)>,
        pub order: VecDeque<(u16, u64)>,
    }

    static CACHE: OnceLock<Mutex<Cache>> = OnceLock::new();

    pub(super) fn lock() -> &'static Mutex<Cache> {
        CACHE.get_or_init(|| {
            Mutex::new(Cache {
                cursor: 0,
                tick: 0,
                ports: HashMap::new(),
                order: VecDeque::new(),
            })
        })
    }

    pub(super) fn clear() {
        if let Ok(mut cache) = lock().lock() {
            cache.cursor = 0;
            cache.tick = 0;
            cache.ports.clear();
            cache.ports.shrink_to_fit();
            cache.order.clear();
            cache.order.shrink_to_fit();
        }
    }

    pub(super) fn snapshot(cache: &Cache) -> HashMap<u16, ActivityProcess> {
        cache
            .ports
            .iter()
            .map(|(&port, (proc_info, _))| (port, proc_info.clone()))
            .collect()
    }

    pub(super) fn lookup(cache: &Cache, ports: &[u16]) -> HashMap<u16, ActivityProcess> {
        let mut out = HashMap::with_capacity(ports.len().min(cache.ports.len()));
        for &port in ports {
            if let Some((proc_info, _)) = cache.ports.get(&port) {
                out.entry(port).or_insert_with(|| proc_info.clone());
            }
        }
        out
    }
}

/// Drops cached NE relay-port entries and shrinks their backing allocations.
pub fn clear_activity_port_cache() {
    #[cfg(target_os = "macos")]
    activity_port_cache::clear();
}

/// Latest NE relay-port → process map for only the requested `ports`.
/// Avoids cloning the full 2,000-entry cache on every connections poll.
pub fn lookup_activity_processes(
    system_extension: bool,
    ports: &[u16],
) -> std::collections::HashMap<u16, ActivityProcess> {
    #[cfg(target_os = "macos")]
    {
        if !system_extension {
            activity_port_cache::clear();
            return std::collections::HashMap::new();
        }
        if !login_item::is_bundled() {
            return std::collections::HashMap::new();
        }
        refresh_activity_port_cache();
        if ports.is_empty() {
            return std::collections::HashMap::new();
        }
        activity_port_cache::lock()
            .lock()
            .map(|cache| activity_port_cache::lookup(&cache, ports))
            .unwrap_or_default()
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = (system_extension, ports);
        std::collections::HashMap::new()
    }
}

#[cfg(target_os = "macos")]
fn refresh_activity_port_cache() {
    let cache_mutex = activity_port_cache::lock();
    let start_cursor = cache_mutex.lock().map(|c| c.cursor).unwrap_or(0);
    let mut cursor = start_cursor;
    let mut reset = false;
    let mut updates: Vec<(u16, ActivityProcess)> = Vec::new();
    let mut any_ok = false;

    for page in 0..4 {
        let value = unsafe { ffi::myproxy_ne_activity_batch(cursor, 500) };
        let Some(json) = take_error(value) else {
            break;
        };
        let Ok(batch) = serde_json::from_str::<ActivityBatch>(&json) else {
            break;
        };
        if !batch.ok {
            // Transient IPC timeout/error: preserve cached ports without
            // resetting or issuing a second blocking FFI call.
            break;
        }
        any_ok = true;
        if page == 0 && cursor > 0 && batch.next_cursor < cursor {
            // Provider restarted and sequence reset below our cursor; re-sync from 0.
            reset = true;
            cursor = 0;
            updates.clear();
            continue;
        }
        for entry in batch.entries {
            if entry.relay_local_port > 0 && joinable_relay_state(&entry.relay_state) {
                updates.push((
                    entry.relay_local_port,
                    ActivityProcess {
                        display: entry.process,
                        matcher: entry.matcher,
                    },
                ));
            }
        }
        let progressed = batch.next_cursor > cursor;
        cursor = batch.next_cursor;
        if !batch.has_more || !progressed {
            break;
        }
    }

    if !any_ok {
        return;
    }
    let Ok(mut cache) = cache_mutex.lock() else {
        return;
    };
    if reset {
        cache.ports.clear();
        cache.order.clear();
    }
    cache.cursor = cursor;
    for (port, proc_info) in updates {
        cache.tick = cache.tick.wrapping_add(1);
        let stamp = cache.tick;
        cache.ports.insert(port, (proc_info, stamp));
        cache.order.push_back((port, stamp));
    }
    while cache.ports.len() > activity_port_cache::MAX_CACHED_PORTS {
        let Some((evict_port, evict_stamp)) = cache.order.pop_front() else {
            break;
        };
        if cache
            .ports
            .get(&evict_port)
            .is_some_and(|(_, current_stamp)| *current_stamp == evict_stamp)
        {
            cache.ports.remove(&evict_port);
        }
    }
    // Keep stale entries in `order` bounded too.
    if cache.order.len() > activity_port_cache::MAX_CACHED_PORTS * 2 {
        let cache = &mut *cache;
        let ports = &cache.ports;
        cache
            .order
            .retain(|(p, s)| ports.get(p).is_some_and(|(_, current)| *current == *s));
    }
}

/// Latest NE relay-port → process map. Empty when SE is off or the host cannot read activity.
pub fn activity_process_by_port(
    system_extension: bool,
) -> std::collections::HashMap<u16, ActivityProcess> {
    #[cfg(target_os = "macos")]
    {
        if !system_extension {
            activity_port_cache::clear();
            return std::collections::HashMap::new();
        }
        if !login_item::is_bundled() {
            return std::collections::HashMap::new();
        }
        refresh_activity_port_cache();
        activity_port_cache::lock()
            .lock()
            .map(|cache| activity_port_cache::snapshot(&cache))
            .unwrap_or_default()
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = system_extension;
        std::collections::HashMap::new()
    }
}

/// Reads a bounded in-memory host snapshot. The host refreshes its existing
/// provider status channel at most once per two seconds without reconnecting.
pub fn status() -> RuntimeStatus {
    #[cfg(target_os = "macos")]
    if login_item::is_bundled() {
        let value = unsafe { ffi::myproxy_ne_status() };
        if let Some(json) = take_error(value) {
            if let Ok(status) = serde_json::from_str(&json) {
                return status;
            }
        }
        let mut status = unavailable_status();
        status.phase = Phase::Failed;
        status.message = Some("无法读取系统接管状态".into());
        return status;
    }
    unavailable_status()
}

/// Deadline loops must not pump the process run loop. `RunLoop.run(until:)`
/// can sit inside a blocked Network Extension source and never return, which
/// is how a 30s `wait_disabled` became a multi-hour apply.
fn wait_poll_interval() {
    std::thread::sleep(Duration::from_millis(100));
}

/// The core must keep `:1053` until capture and DNS are both proven down.
/// Unknown DNS state is not proof that macOS restored its resolver settings.
pub fn capture_released_for_core_stop(status: &RuntimeStatus) -> bool {
    matches!(status.phase, Phase::Unsupported | Phase::Unbundled)
        || (status.observed
            && status.phase == Phase::Disabled
            && status.dns_phase == DnsPhase::Disabled)
}

/// Shutdown is complete only after both native managers acknowledge disable.
/// Unknown DNS state is not proof that macOS restored its resolver settings.
pub fn wait_disabled(timeout: Duration) -> Result<()> {
    let deadline = Instant::now() + timeout;
    loop {
        let current = status();
        if capture_released_for_core_stop(&current) {
            return Ok(());
        }
        if current.phase == Phase::Failed {
            bail!(
                "系统接管关闭失败：{}",
                current.message.as_deref().unwrap_or(current.phase.label())
            );
        }
        if Instant::now() >= deadline {
            bail!(
                "等待系统接管关闭超时：{}；DNS {}",
                current.phase.label(),
                current.dns_phase.label()
            );
        }
        wait_poll_interval();
    }
}

/// Opens Login Items & Extensions so the user can allow the System Extension.
pub fn open_login_items_settings() -> Result<()> {
    #[cfg(target_os = "macos")]
    {
        let status = std::process::Command::new("open")
            .arg(crate::setup::LOGIN_ITEMS_PREFERENCE)
            .status()?;
        if !status.success() {
            bail!("无法打开系统设置");
        }
        return Ok(());
    }
    #[cfg(not(target_os = "macos"))]
    bail!("仅 macOS 可打开系统设置")
}

pub fn prepare_request(request: &EnableRequest) -> Result<()> {
    validate_request(request)?;
    #[cfg(not(target_os = "macos"))]
    bail!("System Extension is macOS-only");
    #[cfg(target_os = "macos")]
    {
        activity_port_cache::clear();
        if !login_item::is_bundled() {
            bail!("系统接管需要包含 Network Extension 的已签名 .app");
        }
        let json = serde_json::to_string(request)?;
        let mut error = std::ptr::null_mut();
        let rc = unsafe { ffi::myproxy_ne_validate(c_string(&json).as_ptr(), &mut error) };
        let message = take_error(error);
        if rc != 0 {
            bail!(
                "{}",
                message.unwrap_or_else(|| "系统接管配置校验失败".into())
            );
        }
        Ok(())
    }
}

fn validate_request(request: &EnableRequest) -> Result<()> {
    if !request.gfw_domains.is_empty() {
        bail!("系统接管不再嵌入 GFWList 域名");
    }
    if request
        .dest_rules
        .iter()
        .any(|rule| gfw::gfw_group(&rule.via).is_some() && rule.kind == "cidr")
    {
        bail!("GFWList 无法与网段规则求交，请改用节点组或域名条件");
    }
    Ok(())
}

pub fn inbound_plan(strategy: &Strategy) -> EnableRequest {
    try_inbound_plan(strategy).expect("valid Network Extension listener plan")
}

pub fn try_inbound_plan(strategy: &Strategy) -> Result<EnableRequest> {
    let mut current = SESSION.lock().expect("ne session");
    let mut draft = current.clone();
    let request = build_inbound_plan(strategy, &mut draft)?;
    *current = draft;
    Ok(request)
}

/// Validate against a private copy. Failed candidates must not consume listener
/// ports or invalidate the running plan, even when the Mixed port changes.
pub(crate) fn validate_candidate<T>(
    strategy: &Strategy,
    validate: impl FnOnce(Option<&EnableRequest>) -> Result<T>,
) -> Result<(Option<EnableRequest>, T)> {
    if !strategy.system_extension {
        return Ok((None, validate(None)?));
    }
    validate_session(&SESSION, strategy, validate)
}

fn validate_session<T>(
    session: &Mutex<Option<Session>>,
    strategy: &Strategy,
    validate: impl FnOnce(Option<&EnableRequest>) -> Result<T>,
) -> Result<(Option<EnableRequest>, T)> {
    let mut draft = session.lock().expect("ne session").clone();
    let base = draft.as_ref().map(|s| s.revision);
    let request = build_inbound_plan(strategy, &mut draft)?;
    let result = validate(Some(&request))?;
    let mut current = session.lock().expect("ne session");
    if current.as_ref().map(|s| s.revision) != base {
        bail!("系统接管配置已变化，请重新应用");
    }
    *current = draft;
    Ok((Some(request), result))
}

fn build_inbound_plan(strategy: &Strategy, session: &mut Option<Session>) -> Result<EnableRequest> {
    let socks_port = crate::endpoints::network_extension_socks_port(strategy.mixed_port);
    let controller = crate::endpoints::controller_port(strategy.mixed_port);
    let session = session.get_or_insert_with(|| Session {
        revision: 0,
        username: format!("ne-{}", Uuid::new_v4().simple()),
        password: Uuid::new_v4().simple().to_string(),
        socks_port,
        group_ports: BTreeMap::new(),
        next_port: socks_port.checked_add(1).unwrap_or(1),
        last_face: None,
    });
    if session.socks_port != socks_port {
        session.socks_port = socks_port;
        session.group_ports.clear();
        session.next_port = socks_port.checked_add(1).unwrap_or(1);
    }

    let mut process_rules = Vec::new();
    let mut dest_rules = Vec::new();
    let mut order = 0u64;
    let mut needed = Vec::new();
    let mut gfw_needed = Vec::new();
    if strategy.extension_mode == InboundMode::Rule {
        for set in &strategy.rule_sets {
            let via = set.via.trim();
            if via.is_empty() {
                continue;
            }
            let capture_via = if let Some(group) = gfw::gfw_group(via) {
                format!("gfw:{}", via_target(group, strategy))
            } else {
                via_target(via, strategy)
            };
            let mut pins_inlet = false;
            for matcher in &set.matchers {
                let value = matcher.value.trim();
                if value.is_empty() {
                    continue;
                }
                match matcher.kind.as_str() {
                    "app" => {
                        pins_inlet = true;
                        push_app_patterns(&mut process_rules, order, value, &capture_via);
                    }
                    "domain" | "suffix" | "keyword" | "cidr" => {
                        if matcher.kind == "cidr" && gfw::gfw_group(&capture_via).is_some() {
                            bail!("GFWList 无法与网段规则求交，请改用节点组或域名条件");
                        }
                        pins_inlet = true;
                        dest_rules.push(DestRule {
                            order,
                            kind: matcher.kind.clone(),
                            value: value.to_string(),
                            via: capture_via.clone(),
                        });
                    }
                    _ => {}
                }
                order = order.saturating_add(1);
            }
            if !pins_inlet {
                continue;
            }
            if gfw::gfw_group(&capture_via).is_some() {
                if !gfw_needed.iter().any(|existing| existing == &capture_via) {
                    gfw_needed.push(capture_via);
                }
            } else if let Some(name) = pin_group(&capture_via, strategy) {
                if !needed.iter().any(|existing| existing == &name) {
                    needed.push(name);
                }
            }
        }
    }

    let group_ports = allocate_named_ports(
        &needed,
        session,
        socks_port,
        controller,
        strategy.mixed_port,
    )?;
    let gfw_ports = allocate_named_ports(
        &gfw_needed,
        session,
        socks_port,
        controller,
        strategy.mixed_port,
    )?;

    let face = CaptureFace {
        socks_port,
        process_rules: process_rules.clone(),
        dest_rules: dest_rules.clone(),
        gfw_domains: Vec::new(),
        group_ports: group_ports.clone(),
        gfw_ports: gfw_ports.clone(),
        tailnet: strategy.tailscale,
    };
    if session.last_face.as_deref() != Some(&face) {
        session.revision = session.revision.saturating_add(1);
        session.last_face = Some(face.into());
    }

    Ok(EnableRequest {
        revision: session.revision,
        operation_revision: 0,
        socks_port,
        username: session.username.clone(),
        password: session.password.clone(),
        process_rules,
        dest_rules,
        gfw_domains: Vec::new(),
        group_ports,
        gfw_ports,
        dns_resolvers: crate::endpoints::DNS_NAMESERVERS
            .iter()
            .map(|resolver| (*resolver).to_string())
            .collect(),
        capture_private_networks: strategy.lan_capture,
        tailnet: strategy.tailscale,
    })
}

fn allocate_named_ports(
    names: &[String],
    session: &mut Session,
    socks_port: u16,
    controller: u16,
    mixed: u16,
) -> Result<Vec<GroupPort>> {
    let mut ports = Vec::new();
    for name in names {
        let port = if let Some(port) = session.group_ports.get(name).copied() {
            port
        } else {
            let port = next_listener_port(
                session.next_port,
                socks_port,
                controller,
                mixed,
                &session.group_ports,
            )?;
            session.group_ports.insert(name.clone(), port);
            session.next_port = port.checked_add(1).unwrap_or(1024);
            port
        };
        ports.push(GroupPort {
            name: name.clone(),
            port,
        });
    }
    Ok(ports)
}

fn push_app_patterns(process_rules: &mut Vec<ProcessRule>, order: u64, value: &str, via: &str) {
    let pattern = value.trim();
    if pattern.is_empty() {
        return;
    }
    if !process_rules
        .iter()
        .any(|rule| rule.pattern == pattern && rule.via == via)
    {
        process_rules.push(ProcessRule {
            order,
            pattern: pattern.to_string(),
            via: via.to_string(),
        });
    }
    if pattern.contains('*') || pattern.contains('?') {
        return;
    }
    let wildcard = format!("{pattern}*");
    if !process_rules
        .iter()
        .any(|rule| rule.pattern == wildcard && rule.via == via)
    {
        process_rules.push(ProcessRule {
            order,
            pattern: wildcard,
            via: via.to_string(),
        });
    }
}

fn pin_group(via: &str, strategy: &Strategy) -> Option<String> {
    let target = via_target(via, strategy);
    if matches!(target.as_str(), "DIRECT" | "REJECT") {
        None
    } else {
        Some(target)
    }
}

fn next_listener_port(
    start: u16,
    socks_port: u16,
    controller: u16,
    mixed: u16,
    used: &BTreeMap<String, u16>,
) -> Result<u16> {
    let mut port = start.max(1024);
    for _ in 1024..=u16::MAX {
        if ![
            socks_port,
            controller,
            mixed,
            crate::endpoints::tailscale_socks_port(mixed),
            crate::endpoints::DNS_LISTEN_PORT,
        ]
        .contains(&port)
            && !used.values().any(|used| *used == port)
        {
            return Ok(port);
        }
        port = port.checked_add(1).unwrap_or(1024);
    }
    bail!("没有可用的系统接管内部监听端口")
}

/// Reuse the exact candidate/restored listener credentials and capture plan.
/// Only the operation identity changes; a new process must never regenerate
/// credentials for SOCKS listeners that are already running from saved YAML.
pub fn enable_request_async(request: &EnableRequest) -> Result<()> {
    validate_request(request)?;
    #[cfg(not(target_os = "macos"))]
    bail!("System Extension is macOS-only");
    #[cfg(target_os = "macos")]
    {
        activity_port_cache::clear();
        if !login_item::is_bundled() {
            bail!("系统接管需要包含 Network Extension 的已签名 .app");
        }
        if capture_is_current(
            LAST_SUBMITTED.lock().expect("ne last request").as_ref(),
            request,
            &status(),
        ) {
            return Ok(());
        }
        let submitted = request.clone();
        let mut request = request.clone();
        request.operation_revision = OPERATION_REVISION.fetch_add(1, Ordering::SeqCst) + 1;
        let json = serde_json::to_string(&request)?;
        let mut error = std::ptr::null_mut();
        let rc = unsafe { ffi::myproxy_ne_enable(c_string(&json).as_ptr(), &mut error) };
        let message = take_error(error);
        if rc != 1 {
            bail!(
                "{}",
                message.unwrap_or_else(|| "系统接管请求提交失败".into())
            );
        }
        activity_port_cache::clear();
        *LAST_SUBMITTED.lock().expect("ne last request") = Some(submitted);
        log::info(
            "ne",
            format!("submitted capture revision={}", request.revision),
        );
        Ok(())
    }
}

fn capture_is_current(
    previous: Option<&EnableRequest>,
    request: &EnableRequest,
    status: &RuntimeStatus,
) -> bool {
    previous == Some(request) && status.is_running_for(request.revision)
}

pub fn disable_async() -> Result<()> {
    *LAST_SUBMITTED.lock().expect("ne last request") = None;
    let revision = OPERATION_REVISION.fetch_add(1, Ordering::SeqCst) + 1;
    #[cfg(not(target_os = "macos"))]
    {
        let _ = revision;
        Ok(())
    }
    #[cfg(target_os = "macos")]
    {
        activity_port_cache::clear();
        if !login_item::is_bundled() {
            return Ok(());
        }
        let mut error = std::ptr::null_mut();
        let rc = unsafe { ffi::myproxy_ne_disable(revision, &mut error) };
        let message = take_error(error);
        if rc == 1 {
            log::info("ne", "submitted capture stop");
            Ok(())
        } else {
            bail!(
                "{}",
                message.unwrap_or_else(|| "关闭系统接管请求提交失败".into())
            )
        }
    }
}

#[cfg(target_os = "macos")]
fn c_string(value: &str) -> std::ffi::CString {
    std::ffi::CString::new(value.replace('\0', "")).expect("c string")
}

#[cfg(target_os = "macos")]
fn take_error(ptr: *mut std::os::raw::c_char) -> Option<String> {
    if ptr.is_null() {
        return None;
    }
    let message = unsafe { std::ffi::CStr::from_ptr(ptr) }
        .to_string_lossy()
        .into_owned();
    unsafe { ffi::myproxy_ne_free_string(ptr) };
    Some(message)
}

#[cfg(target_os = "macos")]
mod ffi {
    use std::os::raw::c_char;

    unsafe extern "C" {
        pub fn myproxy_ne_validate(json: *const c_char, error_out: *mut *mut c_char) -> i32;
        pub fn myproxy_ne_enable(json: *const c_char, error_out: *mut *mut c_char) -> i32;
        pub fn myproxy_ne_disable(operation_revision: u64, error_out: *mut *mut c_char) -> i32;
        pub fn myproxy_ne_status() -> *mut c_char;
        pub fn myproxy_ne_activity_batch(cursor: u64, limit: u32) -> *mut c_char;
        pub fn myproxy_ne_recent_flows(limit: u32) -> *mut c_char;
        #[allow(dead_code)]
        pub fn myproxy_ne_wait(milliseconds: u32);
        pub fn myproxy_ne_free_string(value: *mut c_char);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::strategy::{InboundMode, RoutingProfile, Strategy};

    #[test]
    fn rule_mode_pins_app_matchers() {
        let mut strategy = Strategy::default();
        strategy.system_extension = true;
        strategy.extension_mode = InboundMode::Rule;
        let plan = inbound_plan(&strategy);
        assert!(
            !plan.process_rules.is_empty(),
            "rule mode should keep process pins"
        );
        assert!(
            !plan.dest_rules.is_empty(),
            "rule mode should keep user domain pins"
        );
        assert!(
            !plan.group_ports.is_empty(),
            "rule mode should keep group SOCKS"
        );
        assert!(plan.gfw_domains.is_empty());
        assert!(plan.gfw_ports.is_empty());
    }

    #[test]
    fn gfw_via_requests_group_and_keeps_prefix() {
        let mut strategy = Strategy::default();
        strategy.system_extension = true;
        strategy.extension_mode = InboundMode::Rule;
        if let Some(set) = strategy.rule_sets.first_mut() {
            set.via = "gfw:Default".into();
            set.matchers = vec![crate::strategy::Matcher {
                kind: "app".into(),
                value: "Chrome".into(),
            }];
        }
        let plan = inbound_plan(&strategy);
        assert_eq!(plan.process_rules[0].via, "gfw:PROXY");
        assert!(
            plan.gfw_ports.iter().any(|port| port.name == "gfw:PROXY"),
            "process gfw via should allocate a GFW inlet: {:?}",
            plan.gfw_ports
        );
        assert!(
            plan.group_ports.is_empty(),
            "process gfw via must not pin the unwrapped group SOCKS: {:?}",
            plan.group_ports
        );
        assert!(plan.gfw_domains.is_empty());
    }

    #[test]
    fn dest_gfw_keeps_user_host_without_list() {
        let mut strategy = Strategy::default();
        strategy.system_extension = true;
        strategy.extension_mode = InboundMode::Rule;
        strategy.rule_sets = vec![crate::strategy::RuleSet {
            id: "safari".into(),
            name: "Safari".into(),
            via: "gfw:Default".into(),
            dns_ipv4_only: false,
            matchers: vec![crate::strategy::Matcher {
                kind: "suffix".into(),
                value: "example.com".into(),
            }],
        }];
        let plan = inbound_plan(&strategy);
        assert_eq!(
            plan.dest_rules
                .iter()
                .find(|rule| rule.value == "example.com")
                .map(|rule| rule.via.as_str()),
            Some("gfw:PROXY")
        );
        assert!(
            plan.gfw_ports.iter().any(|port| port.name == "gfw:PROXY"),
            "{:?}",
            plan.gfw_ports
        );
        assert!(plan.gfw_domains.is_empty());
    }

    #[test]
    fn rule_mode_resolves_via_and_expands_app_helpers() {
        let mut strategy = Strategy::default();
        strategy.system_extension = true;
        strategy.extension_mode = InboundMode::Rule;
        strategy.groups = vec![
            crate::strategy::Group::all_nodes("Default".into(), "select".into()),
            crate::strategy::Group::all_nodes("AI Proxy".into(), "select".into()),
        ];
        if let Some(set) = strategy.rule_sets.first_mut() {
            set.via = "default".into();
            set.matchers = vec![crate::strategy::Matcher {
                kind: "app".into(),
                value: "T3 Code (Nightly)".into(),
            }];
        }
        strategy.rule_sets.push(crate::strategy::RuleSet {
            id: "cpa".into(),
            name: "CPA".into(),
            via: "AI Proxy".into(),
            dns_ipv4_only: false,
            matchers: vec![crate::strategy::Matcher {
                kind: "suffix".into(),
                value: "cpa.leaper.one".into(),
            }],
        });
        let plan = inbound_plan(&strategy);
        assert!(
            plan.process_rules
                .iter()
                .any(|rule| rule.pattern == "T3 Code (Nightly)" && rule.via == "Default"),
            "resolved via should match the stored group name: {:?}",
            plan.process_rules
        );
        assert!(
            plan.process_rules
                .iter()
                .any(|rule| rule.pattern == "T3 Code (Nightly)*" && rule.via == "Default"),
            "exact app pins should also capture Electron helpers: {:?}",
            plan.process_rules
        );
        assert_eq!(
            plan.dest_rules
                .iter()
                .find(|rule| rule.value == "cpa.leaper.one")
                .map(|rule| rule.via.as_str()),
            Some("AI Proxy")
        );
        assert!(
            plan.group_ports.iter().any(|port| port.name == "Default"),
            "{:?}",
            plan.group_ports
        );
        assert!(
            plan.group_ports.iter().any(|port| port.name == "AI Proxy"),
            "user dest pins should allocate a group SOCKS: {:?}",
            plan.group_ports
        );
    }

    #[test]
    fn gfwlist_profile_keeps_user_dest_without_list() {
        let mut strategy = Strategy::default();
        strategy.system_extension = true;
        strategy.extension_mode = InboundMode::Rule;
        strategy.routing_profile = RoutingProfile::Gfwlist;
        let plan = inbound_plan(&strategy);
        assert!(
            !plan.dest_rules.is_empty(),
            "user dest pins stay in the capture plan"
        );
        assert!(plan.gfw_domains.is_empty());
    }

    #[test]
    fn failed_candidates_do_not_consume_ports_or_replace_the_live_plan() {
        let session = Mutex::new(None);
        let mut strategy = Strategy::default();
        strategy.system_extension = true;
        let (active, _) = validate_session(&session, &strategy, |_| Ok(())).unwrap();
        let next = session.lock().unwrap().as_ref().unwrap().next_port;
        for offset in 1..=100 {
            let mut candidate = strategy.clone();
            candidate.mixed_port += offset;
            let result = validate_session(&session, &candidate, |plan| -> Result<()> {
                assert_ne!(plan, active.as_ref());
                anyhow::bail!("invalid candidate")
            });
            assert!(result.is_err());
        }
        assert_eq!(session.lock().unwrap().as_ref().unwrap().next_port, next);
        let (restored, _) = validate_session(&session, &strategy, |_| Ok(())).unwrap();
        assert_eq!(active, restored);
    }

    #[test]
    fn validation_does_not_overwrite_a_newer_listener_plan() {
        let session = Mutex::new(None);
        let strategy = Strategy::default();
        let mut newer = strategy.clone();
        newer.mixed_port += 10;
        let stale = validate_session(&session, &strategy, |_| {
            validate_session(&session, &newer, |_| Ok(()))?;
            Ok(())
        });
        assert!(stale.is_err());
        let active = session.lock().unwrap();
        assert_eq!(
            active.as_ref().unwrap().socks_port,
            crate::endpoints::network_extension_socks_port(newer.mixed_port)
        );
    }

    #[test]
    fn port_cleanup_waits_for_the_current_session_and_keeps_both_inlets() {
        let mut request = inbound_plan(&Strategy::default());
        let mut session = Session {
            revision: request.revision,
            username: request.username.clone(),
            password: request.password.clone(),
            socks_port: request.socks_port,
            group_ports: BTreeMap::from([
                ("old".into(), 8081),
                ("active".into(), 8082),
                ("gfw:active".into(), 8083),
            ]),
            next_port: 8084,
            last_face: Some(Arc::new(CaptureFace {
                socks_port: request.socks_port,
                process_rules: vec![],
                dest_rules: vec![],
                gfw_domains: vec![],
                group_ports: vec![GroupPort { name: "active".into(), port: 8082 }],
                gfw_ports: vec![GroupPort { name: "gfw:active".into(), port: 8083 }],
                tailnet: false,
            })),
        };
        let current = request.revision;
        request.revision = 0;
        session.prune_ports(Some(&request));
        assert_eq!(session.group_ports.len(), 3);
        let restored = allocate_named_ports(&["old".into()], &mut session, 8080, 8180, 7890)
            .expect("rollback must reuse its original inlet");
        assert_eq!(restored[0].port, 8081);
        request.revision = current;
        session.prune_ports(Some(&request));
        assert_eq!(session.group_ports.len(), 2);
        assert_eq!(session.group_ports["active"], 8082);
        assert_eq!(session.group_ports["gfw:active"], 8083);
        assert_eq!(session.next_port, 8084);
        for i in 0..100 {
            session.group_ports.insert(format!("removed-{i}"), 9000 + i);
            session.prune_ports(None);
            assert_eq!(session.group_ports.len(), 2);
        }
    }

    #[test]
    fn group_listener_ports_skip_the_tailscale_socks_port() {
        let mixed = 7890;
        let socks = crate::endpoints::network_extension_socks_port(mixed);
        let controller = crate::endpoints::controller_port(mixed);
        let tailscale = crate::endpoints::tailscale_socks_port(mixed);
        assert_eq!((controller, tailscale), (7997, 7998));
        let port = next_listener_port(controller, socks, controller, mixed, &BTreeMap::new())
            .expect("free port");
        assert_eq!(port, tailscale + 1);
    }

    #[test]
    fn joinable_relay_states_are_live_or_completed() {
        assert!(joinable_relay_state("connecting"));
        assert!(joinable_relay_state("completed"));
        assert!(!joinable_relay_state("failed"));
        assert!(!joinable_relay_state("notApplicable"));
    }

    #[test]
    fn activity_map_skips_ffi_when_system_extension_is_off() {
        assert!(activity_process_by_port(false).is_empty());
    }

    #[test]
    fn lan_capture_is_copied_into_enable_request() {
        let mut strategy = Strategy::default();
        strategy.system_extension = true;
        strategy.lan_capture = true;
        let plan = inbound_plan(&strategy);
        assert!(plan.capture_private_networks);
    }

    #[test]
    fn enable_request_carries_the_configured_dns_resolvers() {
        let mut strategy = Strategy::default();
        strategy.system_extension = true;
        let plan = inbound_plan(&strategy);
        assert_eq!(
            plan.dns_resolvers,
            crate::endpoints::DNS_NAMESERVERS
                .iter()
                .map(|resolver| resolver.to_string())
                .collect::<Vec<_>>()
        );
    }

    #[test]
    fn enable_request_json_uses_dns_resolvers_camel_case() {
        let request = EnableRequest {
            revision: 1,
            operation_revision: 1,
            socks_port: 1080,
            username: "u".into(),
            password: "p".into(),
            process_rules: vec![],
            dest_rules: vec![],
            gfw_domains: vec![],
            group_ports: vec![],
            gfw_ports: vec![],
            dns_resolvers: vec!["1.1.1.1".into(), "8.8.8.8".into()],
            capture_private_networks: false,
            tailnet: true,
        };
        let value = serde_json::to_value(&request).unwrap();
        assert_eq!(
            value["dnsResolvers"],
            serde_json::json!(["1.1.1.1", "8.8.8.8"])
        );
        assert!(value.get("dns_resolvers").is_none());
        assert_eq!(value["tailnet"], serde_json::json!(true));
    }

    #[test]
    fn tailscale_sets_tailnet_and_bumps_the_capture_revision() {
        let mut strategy = Strategy::default();
        strategy.system_extension = true;
        strategy.extension_mode = InboundMode::Direct;
        let off = inbound_plan(&strategy);
        assert!(!off.tailnet);
        strategy.tailscale = true;
        let on = inbound_plan(&strategy);
        assert!(on.tailnet, "applies to every inbound mode");
        assert!(on.revision > off.revision, "a live update needs a newer revision");
    }

    #[test]
    fn non_rule_mode_clears_process_pins() {
        let mut strategy = Strategy::default();
        strategy.system_extension = true;
        strategy.extension_mode = InboundMode::Global;
        let plan = inbound_plan(&strategy);
        assert!(plan.process_rules.is_empty());
        assert!(plan.dest_rules.is_empty());
        assert!(plan.group_ports.is_empty());
        assert!(plan.gfw_ports.is_empty());
    }

    #[test]
    fn core_stops_only_after_capture_and_dns_are_down() {
        let unbundled = unavailable_status();
        assert!(capture_released_for_core_stop(&unbundled));

        let mut running = unbundled.clone();
        running.phase = Phase::Running;
        running.dns_phase = DnsPhase::Running;
        assert!(!capture_released_for_core_stop(&running));

        let mut denied = unbundled.clone();
        denied.phase = Phase::Failed;
        denied.dns_phase = DnsPhase::Unknown;
        denied.message = Some("permission denied".into());
        assert!(!capture_released_for_core_stop(&denied));

        let mut down = unbundled;
        down.phase = Phase::Disabled;
        down.dns_phase = DnsPhase::Disabled;
        assert!(capture_released_for_core_stop(&down));
    }

    #[test]
    fn reuse_capture_requires_the_same_plan_and_confirmed_dns() {
        let request = inbound_plan(&Strategy::default());
        let mut status = unavailable_status();
        status.phase = Phase::Running;
        status.dns_phase = DnsPhase::Running;
        status.capture_enabled = true;
        status.desired_revision = request.revision;
        status.applied_revision = Some(request.revision);
        assert!(capture_is_current(Some(&request), &request, &status));
        assert!(!capture_is_current(None, &request, &status));

        let mut changed = request.clone();
        changed.capture_private_networks = !changed.capture_private_networks;
        assert!(!capture_is_current(Some(&request), &changed, &status));
        changed = request.clone();
        changed.password.push('x');
        assert!(!capture_is_current(Some(&request), &changed, &status));

        status.dns_phase = DnsPhase::Unknown;
        assert!(!capture_is_current(Some(&request), &request, &status));
        status.dns_phase = DnsPhase::Running;
        status.applied_revision = None;
        assert!(!capture_is_current(Some(&request), &request, &status));
        status.applied_revision = Some(request.revision);
        status.desired_revision = request.revision + 1;
        assert!(!capture_is_current(Some(&request), &request, &status));
        status.desired_revision = request.revision;
        status.observed = false;
        assert!(!capture_is_current(Some(&request), &request, &status));
    }
}
