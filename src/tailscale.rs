//! The bundled open-source tailscaled, run as a normal user process in
//! userspace-networking mode. Mihomo reaches the tailnet through the node's
//! loopback SOCKS5 server, and the Network Extension trusts the node's signing
//! identifier, so its WireGuard UDP never enters the transparent proxy.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::{Mutex, MutexGuard};
use std::time::{Duration, Instant};

use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};

use crate::endpoints::tailscale_socks_port;
use crate::log;
use crate::paths;
use crate::process;

/// Mihomo proxy for the node's SOCKS5 server. Reserved from user names.
pub const PROXY_NAME: &str = "myproxy-tailscale";
/// Tailnet address ranges and the MagicDNS suffix, mirrored by
/// `BuiltInTailnetCaptureRule` in the Network Extension.
pub const TAILNET_IPV4: &str = "100.64.0.0/10";
pub const TAILNET_IPV6: &str = "fd7a:115c:a1e0::/48";
pub const MAGICDNS_SUFFIX: &str = "ts.net";

const SOCKET: &str = "tailscaled.sock";
const PID: &str = "tailscaled.pid";
const LOG: &str = "tailscaled.log";

const SOCKET_WAIT: Duration = Duration::from_secs(3);
const STATUS_TIMEOUT: Duration = Duration::from_secs(3);
const STEADY_STATUS_INTERVAL: Duration = Duration::from_secs(15);
const PEERS_INTERVAL: Duration = Duration::from_secs(60);
const TAILSCALE_LOG_MAX_BYTES: u64 = 10 * 1024 * 1024;
const DEFAULT_TAILSCALED_GOMEMLIMIT: &str = "128MiB";
/// Go reads both spellings, so both are removed from the node's environment.
const PROXY_ENV: [&str; 8] = [
    "HTTPS_PROXY",
    "HTTP_PROXY",
    "ALL_PROXY",
    "NO_PROXY",
    "https_proxy",
    "http_proxy",
    "all_proxy",
    "no_proxy",
];
/// A node that keeps exiting is restarted at most this often.
const RESTART_INTERVAL: Duration = Duration::from_secs(10);
/// LocalAPI errors this soon after spawn mean the daemon is still starting.
const STARTUP_GRACE: Duration = Duration::from_secs(10);
/// Each `up` restarts interactive login and voids the pending URL, so a new
/// one only follows an `up` that exited without logging in.
const LOGIN_RETRY: Duration = Duration::from_secs(30);

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum TailscaleState {
    Off,
    Starting,
    NeedsLogin { url: Option<String> },
    Running { ips: Vec<String> },
    Failed { reason: String },
}

struct Node {
    /// SOCKS port the node should serve; `None` while it should not run.
    port: Option<u16>,
    child: Option<(Child, u16)>,
    adopted_pid: Option<(i32, u16)>,
    login: Option<Child>,
    started: Option<Instant>,
    login_started: Option<Instant>,
    last_status_checked: Option<Instant>,
    peers_checked: Option<Instant>,
}

static NODE: Mutex<Node> = Mutex::new(Node {
    port: None,
    child: None,
    adopted_pid: None,
    login: None,
    started: None,
    login_started: None,
    last_status_checked: None,
    peers_checked: None,
});
// Kept apart from NODE so the UI never waits behind a spawn or a status call.
static STATE: Mutex<TailscaleState> = Mutex::new(TailscaleState::Off);

pub fn state() -> TailscaleState {
    STATE.lock().unwrap_or_else(|poisoned| poisoned.into_inner()).clone()
}

/// Starts the node for this Mixed port unless an owned node already serves it.
/// A failure only shows in `state()`; it never fails the core.
pub fn start(mixed_port: u16) {
    let port = tailscale_socks_port(mixed_port);
    let mut node = node();
    node.port = Some(port);
    if !node.serving(port) {
        node.restart(port);
    }
}

/// Lets `poll` supervise a node that an earlier process started.
pub fn adopt(mixed_port: u16) {
    node().port = Some(tailscale_socks_port(mixed_port));
}

pub fn stop() {
    let mut node = node();
    node.port = None;
    node.adopted_pid = None;
    node.last_status_checked = None;
    node.peers_checked = None;
    node.shutdown();
    if let Ok(mut seen) = PEER_PATHS.lock() {
        seen.clear();
    }
    if let Ok(mut net) = NETWORK.lock() {
        net.0.clear();
        net.0.shrink_to_fit();
        net.1.clear();
        net.1.shrink_to_fit();
    }
    set_state(TailscaleState::Off);
}

/// Rotates `tailscaled.log` while running if it exceeds `TAILSCALE_LOG_MAX_BYTES`.
pub fn rotate_log_if_large() {
    let Some(dir) = existing_dir() else {
        return;
    };
    let path = dir.join(LOG);
    let Ok(meta) = fs::metadata(&path) else {
        return;
    };
    if meta.len() < TAILSCALE_LOG_MAX_BYTES {
        return;
    }
    let backup = path.with_extension("log.1");
    if fs::copy(&path, &backup).is_ok() {
        let _ = fs::OpenOptions::new().write(true).truncate(true).open(&path);
    }
}

/// Refreshes `state()` and restarts the node if it exited.
pub fn poll() -> TailscaleState {
    let mut node = node();
    let Some(port) = node.port else {
        return state();
    };
    node.reap_login();
    if !node.serving(port) {
        node.last_status_checked = None;
        if node
            .started
            .is_some_and(|at| at.elapsed() < RESTART_INTERVAL)
        {
            // Keep a start failure's reason until the next attempt.
            if !matches!(state(), TailscaleState::Failed { .. }) {
                set_state(TailscaleState::Failed {
                    reason: "tailscaled 已退出，稍后自动重启".into(),
                });
            }
        } else {
            log::warn("tailscale", "tailscaled is not running; restarting");
            node.restart(port);
        }
        return state();
    }
    let current_state = state();
    let peers_due = node
        .peers_checked
        .is_none_or(|at| at.elapsed() >= PEERS_INTERVAL);
    let status_due = !matches!(current_state, TailscaleState::Running { .. })
        || peers_due
        || node
            .last_status_checked
            .is_none_or(|at| at.elapsed() >= STEADY_STATUS_INTERVAL);
    if !status_due {
        return current_state;
    }
    let socket = match paths::tailscale_dir() {
        Ok(dir) => dir.join(SOCKET),
        Err(error) => {
            set_state(TailscaleState::Failed {
                reason: format!("{error:#}"),
            });
            return state();
        }
    };
    let now = Instant::now();
    node.last_status_checked = Some(now);
    if peers_due {
        node.peers_checked = Some(now);
    }
    let started = node.started;
    let in_grace = started.is_some_and(|at| at.elapsed() < STARTUP_GRACE);
    // The LocalAPI / CLI calls can take seconds. A connect or disconnect must
    // not wait for the node lock behind them.
    drop(node);
    let next = match status_json(&socket, peers_due)
        .and_then(|json| parse_and_observe_status(&json, peers_due))
    {
        Ok(next) => next,
        Err(_) if in_grace => TailscaleState::Starting,
        Err(error) => TailscaleState::Failed {
            reason: format!("{error:#}"),
        },
    };
    let mut node = self::node();
    if node.port != Some(port) || node.started != started {
        // Stopped, moved, or restarted while unlocked. That caller already
        // set the state, and this result describes the previous node.
        return state();
    }
    if next == (TailscaleState::NeedsLogin { url: None })
        && node
            .login_started
            .is_none_or(|at| at.elapsed() >= LOGIN_RETRY)
    {
        node.login(&socket);
    }
    set_state(next);
    state()
}

/// Live state behind our socket, for a process that does not own the node.
pub fn query() -> TailscaleState {
    match existing_dir().map(|dir| dir.join(SOCKET)) {
        Some(socket) if socket.exists() => {
            query_socket(&socket).unwrap_or_else(|error| TailscaleState::Failed {
                reason: format!("{error:#}"),
            })
        }
        _ => TailscaleState::Off,
    }
}

/// Maps `tailscale status --json` onto the node state.
pub fn parse_status(json: &[u8]) -> Result<TailscaleState> {
    #[derive(Deserialize)]
    struct Status {
        #[serde(rename = "BackendState", default)]
        backend_state: String,
        #[serde(rename = "AuthURL", default)]
        auth_url: String,
        #[serde(rename = "TailscaleIPs", default)]
        tailscale_ips: Option<Vec<String>>,
        #[serde(rename = "Self", default)]
        self_status: Option<SelfStatus>,
    }
    #[derive(Deserialize)]
    struct SelfStatus {
        #[serde(rename = "TailscaleIPs", default)]
        tailscale_ips: Option<Vec<String>>,
    }

    let status: Status = serde_json::from_slice(json).context("无法解析 tailscale status")?;
    Ok(match status.backend_state.as_str() {
        "NeedsLogin" => TailscaleState::NeedsLogin {
            // Only a web login link may reach `open`.
            url: Some(status.auth_url).filter(|url| url.starts_with("https://")),
        },
        "Running" => TailscaleState::Running {
            ips: status
                .self_status
                .and_then(|own| own.tailscale_ips)
                .or(status.tailscale_ips)
                .unwrap_or_default(),
        },
        "" | "NoState" | "Starting" => TailscaleState::Starting,
        "NeedsMachineAuth" => TailscaleState::Failed {
            reason: "等待 tailnet 管理员批准此设备".into(),
        },
        "Stopped" => TailscaleState::Failed {
            reason: "节点已停止".into(),
        },
        other => TailscaleState::Failed {
            reason: format!("未知状态 {other}"),
        },
    })
}

/// Without the directory there is no node on our state dir, and users who never
/// enable Tailscale do not get one created.
fn existing_dir() -> Option<PathBuf> {
    let dir = paths::data_dir().ok()?.join("tailscale");
    dir.is_dir().then_some(dir)
}

fn node() -> MutexGuard<'static, Node> {
    NODE.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
}

fn set_state(next: TailscaleState) {
    let mut state = STATE.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
    if let TailscaleState::Failed { reason } = &next {
        // Without the reason a status timeout reads like a dead node.
        if *state != next {
            log::warn("tailscale", format!("state failed: {reason}"));
        }
    } else if std::mem::discriminant(&*state) != std::mem::discriminant(&next) {
        // The login URL can enrol the node, so log only the state kind.
        let kind = serde_json::to_value(&next)
            .ok()
            .and_then(|value| value["state"].as_str().map(str::to_owned))
            .unwrap_or_default();
        log::info("tailscale", format!("state {kind}"));
    }
    *state = next;
}

fn cli(socket: &Path) -> Command {
    let mut command = Command::new(paths::bundled_tailscale());
    command.arg(format!("--socket={}", socket.display()));
    command
}

/// Home relay region and health warnings last seen by `poll`.
static NETWORK: Mutex<(String, Vec<String>)> = Mutex::new((String::new(), Vec::new()));

/// Last reported path of each peer that carried traffic, by node key. Two
/// devices can share a host name, one of them a stale offline entry.
static PEER_PATHS: Mutex<BTreeMap<String, String>> = Mutex::new(BTreeMap::new());

#[cfg(test)]
#[derive(Debug, PartialEq)]
struct PeerPath {
    key: String,
    name: String,
    path: String,
}

#[cfg(test)]
fn peer_paths(json: &[u8]) -> Vec<PeerPath> {
    #[derive(Deserialize)]
    struct Status {
        #[serde(rename = "Peer", default)]
        peers: Option<BTreeMap<String, Peer>>,
    }
    #[derive(Deserialize)]
    struct Peer {
        #[serde(rename = "HostName", default)]
        host_name: String,
        #[serde(rename = "Online", default)]
        online: bool,
        #[serde(rename = "Active", default)]
        active: bool,
        #[serde(rename = "CurAddr", default)]
        cur_addr: String,
        #[serde(rename = "Relay", default)]
        relay: String,
    }
    let Ok(status) = serde_json::from_slice::<Status>(json) else {
        return Vec::new();
    };
    status
        .peers
        .unwrap_or_default()
        .into_iter()
        .filter_map(|(key, peer)| {
            let path = if !peer.online {
                "offline".to_string()
            } else if !peer.active {
                return None;
            } else if !peer.cur_addr.is_empty() {
                "direct".to_string()
            } else {
                format!("relay:{}", peer.relay)
            };
            Some(PeerPath {
                key,
                name: peer.host_name,
                path,
            })
        })
        .collect()
}

fn drop_proxy_env(command: &mut Command) {
    for name in PROXY_ENV {
        command.env_remove(name);
    }
}

fn query_socket(socket: &Path) -> Result<TailscaleState> {
    parse_status(&status_json(socket, false)?)
}

/// Parses status, home relay, health warnings, and (optionally) peer paths
/// in a single JSON pass instead of deserializing the response 2–3 times.
fn parse_and_observe_status(json: &[u8], with_peers: bool) -> Result<TailscaleState> {
    #[derive(Deserialize)]
    struct FullStatus {
        #[serde(rename = "BackendState", default)]
        backend_state: String,
        #[serde(rename = "AuthURL", default)]
        auth_url: String,
        #[serde(rename = "TailscaleIPs", default)]
        tailscale_ips: Option<Vec<String>>,
        #[serde(rename = "Self", default)]
        self_status: Option<FullSelfStatus>,
        #[serde(rename = "Health", default)]
        health: Option<Vec<String>>,
        #[serde(rename = "Peer", default)]
        peers: Option<BTreeMap<String, FullPeer>>,
    }
    #[derive(Deserialize)]
    struct FullSelfStatus {
        #[serde(rename = "TailscaleIPs", default)]
        tailscale_ips: Option<Vec<String>>,
        #[serde(rename = "Relay", default)]
        relay: String,
    }
    #[derive(Deserialize)]
    struct FullPeer {
        #[serde(rename = "HostName", default)]
        host_name: String,
        #[serde(rename = "Online", default)]
        online: bool,
        #[serde(rename = "Active", default)]
        active: bool,
        #[serde(rename = "CurAddr", default)]
        cur_addr: String,
        #[serde(rename = "Relay", default)]
        relay: String,
    }

    let status: FullStatus =
        serde_json::from_slice(json).context("无法解析 tailscale status")?;

    let relay = status
        .self_status
        .as_ref()
        .map(|own| own.relay.as_str())
        .unwrap_or("");
    let health = status.health.unwrap_or_default();
    {
        let mut seen = NETWORK.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        if !relay.is_empty() && seen.0 != relay {
            let from = if seen.0.is_empty() { "-" } else { seen.0.as_str() };
            log::info("tailscale", format!("home relay {from} -> {relay}"));
            seen.0.clear();
            seen.0.push_str(relay);
        }
        if seen.1 != health {
            if health.is_empty() {
                log::info("tailscale", "health warnings cleared");
            } else {
                log::warn("tailscale", format!("health: {}", health.join(" | ")));
            }
            seen.1 = health;
        }
    }

    if with_peers {
        if let Some(peers) = status.peers {
            let mut seen = PEER_PATHS
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            seen.retain(|key, _| peers.contains_key(key));
            for (key, peer) in peers {
                let path = if !peer.online {
                    "offline".to_string()
                } else if !peer.active {
                    continue;
                } else if !peer.cur_addr.is_empty() {
                    "direct".to_string()
                } else {
                    format!("relay:{}", peer.relay)
                };
                let last = seen.get(&key);
                if last == Some(&path) || (last.is_none() && path == "offline") {
                    continue;
                }
                let from = last.map_or("-", String::as_str);
                log::info(
                    "tailscale",
                    format!("peer {} path {from} -> {}", peer.host_name, path),
                );
                seen.insert(key, path);
            }
        }
    }

    Ok(match status.backend_state.as_str() {
        "NeedsLogin" => TailscaleState::NeedsLogin {
            url: Some(status.auth_url).filter(|url| url.starts_with("https://")),
        },
        "Running" => TailscaleState::Running {
            ips: status
                .self_status
                .and_then(|own| own.tailscale_ips)
                .or(status.tailscale_ips)
                .unwrap_or_default(),
        },
        "" | "NoState" | "Starting" => TailscaleState::Starting,
        "NeedsMachineAuth" => TailscaleState::Failed {
            reason: "等待 tailnet 管理员批准此设备".into(),
        },
        "Stopped" => TailscaleState::Failed {
            reason: "节点已停止".into(),
        },
        other => TailscaleState::Failed {
            reason: format!("未知状态 {other}"),
        },
    })
}

fn status_json(socket: &Path, peers: bool) -> Result<Vec<u8>> {
    #[cfg(unix)]
    if let Ok(body) = status_json_localapi(socket, peers) {
        return Ok(body);
    }
    let mut command = cli(socket);
    command.args(["status", "--json"]);
    if !peers {
        command.arg("--peers=false");
    }
    process::output_within(&mut command, STATUS_TIMEOUT).map_err(|error| {
        if error.kind() == std::io::ErrorKind::TimedOut {
            anyhow::anyhow!("tailscaled 无响应")
        } else {
            anyhow::Error::new(error).context("无法运行 tailscale status")
        }
    })
}

/// Queries tailscaled's LocalAPI directly over its Unix domain socket, avoiding
/// spawning the Go `tailscale` CLI binary on every poll tick.
#[cfg(unix)]
fn status_json_localapi(socket: &Path, peers: bool) -> Result<Vec<u8>> {
    use std::io::{Read, Write};
    use std::os::unix::net::UnixStream;

    let mut stream = UnixStream::connect(socket)?;
    stream.set_read_timeout(Some(STATUS_TIMEOUT))?;
    stream.set_write_timeout(Some(STATUS_TIMEOUT))?;
    let path = if peers {
        "/localapi/v0/status"
    } else {
        "/localapi/v0/status?peers=false"
    };
    let req = format!("GET {path} HTTP/1.0\r\nHost: local-tailscaled.sock\r\n\r\n");
    stream.write_all(req.as_bytes())?;
    let mut raw = Vec::with_capacity(4096);
    stream.read_to_end(&mut raw)?;
    let header_end = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .context("localapi missing HTTP headers")?;
    let headers = std::str::from_utf8(&raw[..header_end]).context("localapi headers utf8")?;
    let status_line = headers.lines().next().unwrap_or("");
    if !status_line.contains(" 200 ") {
        bail!("localapi non-200 status: {status_line}");
    }
    Ok(raw[header_end + 4..].to_vec())
}

impl Node {
    fn serving(&mut self, port: u16) -> bool {
        if let Some((child, child_port)) = self.child.as_mut() {
            if matches!(child.try_wait(), Ok(None)) {
                return *child_port == port;
            }
            self.child = None;
        }
        let Some(dir) = existing_dir() else {
            self.adopted_pid = None;
            return false;
        };
        let Some(pid) = read_pid(&dir) else {
            self.adopted_pid = None;
            return false;
        };
        let alive = unsafe { libc::kill(pid, 0) == 0 };
        if !alive {
            self.adopted_pid = None;
            return false;
        }
        if self.adopted_pid == Some((pid, port)) {
            return true;
        }
        let verified = process::process_command(pid).is_some_and(|command| {
            is_node_command(&command, &dir.join("state"))
                && has_arg(&command, &format!("--socks5-server=127.0.0.1:{port}"))
        });
        self.adopted_pid = verified.then_some((pid, port));
        verified
    }

    fn restart(&mut self, port: u16) {
        self.shutdown();
        self.started = Some(Instant::now());
        if let Err(error) = self.spawn(port) {
            set_state(TailscaleState::Failed {
                reason: format!("{error:#}"),
            });
        }
    }

    fn spawn(&mut self, port: u16) -> Result<()> {
        let bin = paths::bundled_tailscaled();
        if !bin.is_file() {
            bail!("缺少 tailscaled，请运行 scripts/fetch-tailscale.sh");
        }
        let dir = paths::tailscale_dir()?;
        let socket = dir.join(SOCKET);
        let _ = fs::remove_file(&socket);
        let log_path = dir.join(LOG);
        let _ = fs::rename(&log_path, log_path.with_extension("log.1"));
        let log_file = fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&log_path)
            .context("tailscaled.log")?;
        // The node dials control and its relays directly. A proxy variable
        // inherited from whatever launched the app would send them through
        // Mixed, and in global mode through a remote node.
        let inherited: Vec<&str> = PROXY_ENV
            .into_iter()
            .filter(|name| std::env::var_os(name).is_some_and(|value| !value.is_empty()))
            .collect();
        let mut command = Command::new(&bin);
        drop_proxy_env(&mut command);
        if std::env::var_os("GOMEMLIMIT").is_none() {
            command.env("GOMEMLIMIT", DEFAULT_TAILSCALED_GOMEMLIMIT);
        }
        let mut child = command
            .arg("--tun=userspace-networking")
            .arg(format!("--socks5-server=127.0.0.1:{port}"))
            .arg(format!("--statedir={}", dir.join("state").display()))
            .arg(format!("--socket={}", socket.display()))
            .stdin(Stdio::null())
            .stdout(Stdio::from(log_file.try_clone()?))
            .stderr(Stdio::from(log_file))
            .spawn()
            .context("无法启动 tailscaled")?;
        if let Err(error) = paths::atomic_write(&dir.join(PID), child.id().to_string().as_bytes()) {
            let _ = child.kill();
            let _ = child.wait();
            return Err(error);
        }
        set_state(TailscaleState::Starting);
        let deadline = Instant::now() + SOCKET_WAIT;
        while !socket.exists() && Instant::now() < deadline {
            if !matches!(child.try_wait(), Ok(None)) {
                bail!("tailscaled 启动后退出，请查看 tailscaled.log");
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        self.child = Some((child, port));
        log::info(
            "tailscale",
            format!(
                "tailscaled started on SOCKS5 port {port} dropped_proxy_env={}",
                if inherited.is_empty() {
                    "none".into()
                } else {
                    inherited.join(",")
                }
            ),
        );
        if socket.exists() {
            self.login(&socket);
        }
        Ok(())
    }

    /// `up` asks control for a login URL and stays alive until login completes,
    /// keeping that URL valid. Shutdown kills it.
    fn login(&mut self, socket: &Path) {
        self.reap_login();
        if self.login.is_some() {
            return;
        }
        self.login_started = Some(Instant::now());
        match cli(socket)
            .args(["up", "--accept-dns=false"])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
        {
            Ok(child) => self.login = Some(child),
            Err(error) => log::warn("tailscale", format!("tailscale up failed: {error:#}")),
        }
    }

    fn reap_login(&mut self) {
        if let Some(child) = self.login.as_mut() {
            if !matches!(child.try_wait(), Ok(None)) {
                self.login = None;
            }
        }
    }

    fn shutdown(&mut self) {
        if let Some(mut login) = self.login.take() {
            let _ = login.kill();
            let _ = login.wait();
        }
        let own = self.child.take().map(|(child, _)| child.id() as i32);
        if let Some(pid) = own {
            process::terminate_pid(pid);
        }
        let Some(dir) = existing_dir() else {
            return;
        };
        let state_dir = dir.join("state");
        let mut leftovers: BTreeSet<i32> = process::pids_named("tailscaled").into_iter().collect();
        leftovers.extend(read_pid(&dir));
        for pid in leftovers {
            if Some(pid) == own
                || !process::process_command(pid)
                    .is_some_and(|command| is_node_command(&command, &state_dir))
            {
                continue;
            }
            log::info("tailscale", format!("stopping leftover tailscaled pid {pid}"));
            if !process::terminate_pid(pid) {
                log::warn("tailscale", format!("tailscaled pid {pid} did not exit"));
            }
        }
        let _ = fs::remove_file(dir.join(PID));
        let _ = fs::remove_file(dir.join(SOCKET));
    }
}

fn read_pid(dir: &Path) -> Option<i32> {
    fs::read_to_string(dir.join(PID)).ok()?.trim().parse().ok()
}

/// Our data directory and its `state` path contain spaces, and `ps` joins
/// argv with spaces, so a whole `--flag=value` ends where the next flag starts.
fn has_arg(command: &str, arg: &str) -> bool {
    command.match_indices(arg).any(|(at, _)| {
        let rest = &command[at + arg.len()..];
        command[..at].ends_with(' ') && (rest.is_empty() || rest.starts_with(" --"))
    })
}

/// Only a tailscaled using our state directory is ours. Never touch another
/// tailscaled, such as one serving the system default socket.
fn is_node_command(command: &str, state_dir: &Path) -> bool {
    let program = command.split(" --").next().unwrap_or_default();
    (program == "tailscaled" || program.ends_with("/tailscaled"))
        && has_arg(command, &format!("--statedir={}", state_dir.display()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn peer_paths_skip_idle_peers_and_name_the_relay() {
        let json = br#"{"Peer":{
            "a":{"HostName":"mac","Online":true,"Active":true,"CurAddr":"192.168.0.7:41641","Relay":"hkg"},
            "b":{"HostName":"win","Online":true,"Active":true,"CurAddr":"","Relay":"sea"},
            "c":{"HostName":"idle","Online":true,"Active":false,"CurAddr":"","Relay":"hkg"},
            "d":{"HostName":"gone","Online":false,"Active":false,"CurAddr":"","Relay":"nue"}
        }}"#;
        let paths: Vec<_> = peer_paths(json)
            .into_iter()
            .map(|peer| (peer.key, peer.name, peer.path))
            .collect();
        assert_eq!(
            paths,
            [
                ("a".to_string(), "mac".to_string(), "direct".to_string()),
                ("b".to_string(), "win".to_string(), "relay:sea".to_string()),
                ("d".to_string(), "gone".to_string(), "offline".to_string()),
            ]
        );
    }

    #[test]
    fn node_command_drops_every_proxy_variable() {
        let mut command = Command::new("tailscaled");
        drop_proxy_env(&mut command);
        let mut removed: Vec<_> = command
            .get_envs()
            .filter(|(_, value)| value.is_none())
            .map(|(name, _)| name.to_string_lossy().into_owned())
            .collect();
        removed.sort();
        // Written out here on purpose: every name Go's proxy lookup reads.
        assert_eq!(
            removed,
            [
                "ALL_PROXY",
                "HTTPS_PROXY",
                "HTTP_PROXY",
                "NO_PROXY",
                "all_proxy",
                "http_proxy",
                "https_proxy",
                "no_proxy",
            ]
        );
    }

    #[test]
    fn status_json_maps_backend_states() {
        let running = br#"{
            "BackendState": "Running",
            "AuthURL": "",
            "TailscaleIPs": ["100.64.0.9"],
            "Self": {"TailscaleIPs": ["100.101.102.103", "fd7a:115c:a1e0::1"]}
        }"#;
        assert_eq!(
            parse_status(running).unwrap(),
            TailscaleState::Running {
                ips: vec!["100.101.102.103".into(), "fd7a:115c:a1e0::1".into()]
            }
        );
        assert_eq!(
            parse_status(br#"{"BackendState":"Running","TailscaleIPs":["100.64.0.9"],"Self":null}"#)
                .unwrap(),
            TailscaleState::Running {
                ips: vec!["100.64.0.9".into()]
            }
        );
        assert_eq!(
            parse_status(
                br#"{"BackendState":"NeedsLogin","AuthURL":"https://login.tailscale.com/a/abc"}"#
            )
            .unwrap(),
            TailscaleState::NeedsLogin {
                url: Some("https://login.tailscale.com/a/abc".into())
            }
        );
        assert_eq!(
            parse_status(br#"{"BackendState":"NeedsLogin","AuthURL":""}"#).unwrap(),
            TailscaleState::NeedsLogin { url: None }
        );
        assert_eq!(
            parse_status(br#"{"BackendState":"NeedsLogin","AuthURL":"file:///etc/passwd"}"#)
                .unwrap(),
            TailscaleState::NeedsLogin { url: None }
        );
        for starting in ["NoState", "Starting"] {
            let json = format!(r#"{{"BackendState":"{starting}"}}"#);
            assert_eq!(
                parse_status(json.as_bytes()).unwrap(),
                TailscaleState::Starting
            );
        }
        assert!(matches!(
            parse_status(br#"{"BackendState":"NeedsMachineAuth"}"#).unwrap(),
            TailscaleState::Failed { .. }
        ));
        assert!(matches!(
            parse_status(br#"{"BackendState":"InUseOtherUser"}"#).unwrap(),
            TailscaleState::Failed { .. }
        ));
        assert!(parse_status(b"not json").is_err());
    }

    #[test]
    fn state_serializes_with_a_kind_tag() {
        assert_eq!(
            serde_json::to_value(TailscaleState::NeedsLogin { url: None }).unwrap(),
            serde_json::json!({"state": "needs_login", "url": null})
        );
        assert_eq!(
            serde_json::to_value(TailscaleState::Off).unwrap(),
            serde_json::json!({"state": "off"})
        );
    }

    #[test]
    fn only_a_node_on_our_state_dir_is_ours() {
        let state = Path::new("/Users/me/Library/Application Support/myproxy/tailscale/state");
        let ours = "/Applications/myproxy.app/Contents/MacOS/tailscaled --tun=userspace-networking --socks5-server=127.0.0.1:7998 --statedir=/Users/me/Library/Application Support/myproxy/tailscale/state --socket=/Users/me/Library/Application Support/myproxy/tailscale/tailscaled.sock";
        assert!(is_node_command(ours, state));
        assert!(has_arg(ours, "--socks5-server=127.0.0.1:7998"));
        assert!(!has_arg(ours, "--socks5-server=127.0.0.1:799"));
        assert!(!is_node_command(
            "/usr/local/bin/tailscaled --statedir=/var/lib/tailscale --socket=/var/run/tailscaled.socket",
            state
        ));
        assert!(!is_node_command(
            "/opt/tailscaled --statedir=/Users/me/Library/Application Support/myproxy/tailscale/state2",
            state
        ));
        assert!(!is_node_command(
            "/Applications/myproxy.app/Contents/MacOS/tailscale --statedir=/Users/me/Library/Application Support/myproxy/tailscale/state",
            state
        ));
    }

    #[cfg(unix)]
    #[test]
    fn localapi_unix_socket_returns_status_json_without_cli() {
        use std::io::{Read, Write};
        use std::os::unix::net::UnixListener;

        let dir = std::env::temp_dir().join(format!("myproxy-ts-test-{}", std::process::id()));
        let _ = fs::create_dir_all(&dir);
        let sock = dir.join("tailscaled.sock");
        let _ = fs::remove_file(&sock);
        let listener = UnixListener::bind(&sock).unwrap();
        let body = br#"{"BackendState":"Running","Self":{"TailscaleIPs":["100.64.0.9"],"Relay":"hkg"},"Health":[]}"#;
        let server = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut buf = [0u8; 512];
            let _ = stream.read(&mut buf);
            let resp = format!(
                "HTTP/1.0 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n",
                body.len()
            );
            stream.write_all(resp.as_bytes()).unwrap();
            stream.write_all(body).unwrap();
        });
        let fetched = status_json_localapi(&sock, false).unwrap();
        server.join().unwrap();
        let state = parse_and_observe_status(&fetched, false).unwrap();
        assert_eq!(
            state,
            TailscaleState::Running {
                ips: vec!["100.64.0.9".into()]
            }
        );
        let _ = fs::remove_dir_all(&dir);
    }
}
