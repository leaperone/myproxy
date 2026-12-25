//! Background mihomo `/connections` collector and incremental delta accounting.

use std::collections::{HashMap, HashSet};
use std::io::{BufReader, Read};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::OnceLock;
use std::time::Duration;

use anyhow::{Context, Result};
use serde::de::{self, Deserializer, Visitor};
use serde::Deserialize;

use crate::endpoints::{controller_port, CONTROLLER_SECRET};
use crate::log;
use crate::network_extension::ActivityProcess;
use crate::supervisor::Supervisor;
use crate::traffic::attribution;
use crate::traffic::identity;
use crate::traffic::model::{
    floor_minute, now_unix_secs, AppIdentity, ConnectionSample, Inbound,
};
use crate::traffic::store::{BucketDelta, ConnectionClose, ConnectionUpsert, TickWrite, TrafficStore};

const ACTIVE_POLL_INTERVAL: Duration = Duration::from_secs(2);
const IDLE_POLL_INTERVAL: Duration = Duration::from_secs(5);
const IDLE_TICKS_BEFORE_BACKOFF: u32 = 3;
const FETCH_TIMEOUT: Duration = Duration::from_millis(1500);

static STARTED: AtomicBool = AtomicBool::new(false);

/// Starts the single background traffic collector thread inside the Host.
/// Safe to call multiple times; subsequent calls are no-ops.
pub fn start() {
    if STARTED.swap(true, Ordering::AcqRel) {
        return;
    }
    let spawned = std::thread::Builder::new()
        .name("traffic-collector".into())
        .spawn(run_loop);
    if let Err(err) = spawned {
        STARTED.store(false, Ordering::Release);
        log::warn("traffic", format!("spawn traffic collector failed: {err}"));
    }
}

fn collector_agent() -> &'static ureq::Agent {
    static AGENT: OnceLock<ureq::Agent> = OnceLock::new();
    AGENT.get_or_init(|| {
        ureq::AgentBuilder::new()
            .timeout_connect(Duration::from_millis(500))
            .max_idle_connections_per_host(2)
            .build()
    })
}

fn auth_header() -> &'static str {
    static HEADER: OnceLock<String> = OnceLock::new();
    HEADER.get_or_init(|| format!("Bearer {CONTROLLER_SECRET}"))
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FullConnectionsSnapshot {
    pub upload_total: u64,
    pub download_total: u64,
    pub connections: Vec<ConnectionSample>,
}

/// Fetches the complete `/connections` payload without UI truncation.
pub fn fetch_full_connections(mixed_port: u16) -> Result<FullConnectionsSnapshot> {
    let port = controller_port(mixed_port);
    let url = format!("http://127.0.0.1:{port}/connections");
    let resp = collector_agent()
        .get(&url)
        .timeout(FETCH_TIMEOUT)
        .set("Authorization", auth_header())
        .call()
        .with_context(|| format!("GET full connections :{port}"))?;
    parse_full_connections(BufReader::with_capacity(64 * 1024, resp.into_reader()))
}

pub fn parse_full_connections<R: Read>(reader: R) -> Result<FullConnectionsSnapshot> {
    let raw: WireResponse = serde_json::from_reader(reader).context("parse full connections json")?;
    let connections = raw
        .connections
        .into_iter()
        .filter(|c| !c.id.is_empty())
        .map(|c| ConnectionSample {
            id: c.id,
            upload: c.upload,
            download: c.download,
            host: c.metadata.host,
            destination_ip: c.metadata.destination_ip,
            destination_port: c.metadata.destination_port,
            network: c.metadata.network,
            chains: c.chains,
            rule: c.rule,
            rule_payload: c.rule_payload,
            source_ip: c.metadata.source_ip,
            source_port: c.metadata.source_port,
            inbound_port: c.metadata.inbound_port,
            inbound_name: c.metadata.inbound_name,
            process: c.metadata.process,
            process_path: c.metadata.process_path,
            start: c.start,
        })
        .collect();
    Ok(FullConnectionsSnapshot {
        upload_total: raw.upload_total,
        download_total: raw.download_total,
        connections,
    })
}

#[derive(Deserialize)]
struct WireResponse {
    #[serde(default, rename = "uploadTotal")]
    upload_total: u64,
    #[serde(default, rename = "downloadTotal")]
    download_total: u64,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    connections: Vec<WireConnection>,
}

#[derive(Deserialize)]
struct WireConnection {
    #[serde(default)]
    id: String,
    #[serde(default)]
    upload: u64,
    #[serde(default)]
    download: u64,
    #[serde(default)]
    start: String,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    chains: Vec<String>,
    #[serde(default)]
    rule: String,
    #[serde(default, rename = "rulePayload")]
    rule_payload: String,
    #[serde(default)]
    metadata: WireMetadata,
}

#[derive(Default, Deserialize)]
struct WireMetadata {
    #[serde(default)]
    network: String,
    #[serde(default)]
    host: String,
    #[serde(default, rename = "destinationIP")]
    destination_ip: String,
    #[serde(
        default,
        rename = "destinationPort",
        deserialize_with = "deserialize_opt_port"
    )]
    destination_port: Option<u16>,
    #[serde(default, rename = "sourceIP")]
    source_ip: String,
    #[serde(default, rename = "sourcePort", deserialize_with = "deserialize_opt_port")]
    source_port: Option<u16>,
    #[serde(
        default,
        rename = "inboundPort",
        deserialize_with = "deserialize_opt_port"
    )]
    inbound_port: Option<u16>,
    #[serde(default, rename = "inboundName")]
    inbound_name: String,
    #[serde(default)]
    process: String,
    #[serde(default, rename = "processPath")]
    process_path: String,
}

fn deserialize_null_default<'de, D, T>(deserializer: D) -> std::result::Result<T, D::Error>
where
    T: Default + Deserialize<'de>,
    D: Deserializer<'de>,
{
    Ok(Option::<T>::deserialize(deserializer)?.unwrap_or_default())
}

fn deserialize_opt_port<'de, D>(deserializer: D) -> std::result::Result<Option<u16>, D::Error>
where
    D: Deserializer<'de>,
{
    struct PortVisitor;
    impl<'de> Visitor<'de> for PortVisitor {
        type Value = Option<u16>;
        fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
            f.write_str("port number or numeric string")
        }
        fn visit_u64<E: de::Error>(self, v: u64) -> std::result::Result<Self::Value, E> {
            Ok(u16::try_from(v).ok().filter(|&p| p > 0))
        }
        fn visit_i64<E: de::Error>(self, v: i64) -> std::result::Result<Self::Value, E> {
            Ok(u16::try_from(v).ok().filter(|&p| p > 0))
        }
        fn visit_str<E: de::Error>(self, v: &str) -> std::result::Result<Self::Value, E> {
            Ok(v.trim().parse::<u16>().ok().filter(|&p| p > 0))
        }
        fn visit_none<E: de::Error>(self) -> std::result::Result<Self::Value, E> {
            Ok(None)
        }
        fn visit_unit<E: de::Error>(self) -> std::result::Result<Self::Value, E> {
            Ok(None)
        }
    }
    deserializer.deserialize_any(PortVisitor)
}

#[derive(Clone, Debug)]
struct ActiveConn {
    last_upload: u64,
    last_download: u64,
    cumulative_upload: u64,
    cumulative_download: u64,
    last_seen_unix: i64,
    started_at: i64,
    identity: AppIdentity,
    inbound: Inbound,
    host: String,
    dest: String,
    network: String,
    chain: String,
    rule: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
struct BucketKey {
    app: String,
    host: String,
    chain: String,
    inbound: Inbound,
}

/// Stateful per-connection and global-total incremental delta accountant.
#[derive(Default)]
pub struct DeltaTracker {
    active: HashMap<String, ActiveConn>,
    last_totals: Option<(u64, u64)>,
}

impl DeltaTracker {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn has_active(&self) -> bool {
        !self.active.is_empty()
    }

    /// Processes one `/connections` snapshot into an atomic `TickWrite`.
    ///
    /// Attribution priority for new connections:
    /// 1. Network Extension overlay (`source_port` → `ActivityProcess`)
    /// 2. Mihomo `metadata.processPath` / `metadata.process`
    /// 3. Loopback `sourceIP` local TCP port scan (called at most once per tick)
    /// 4. `unknown`
    pub fn process_tick<F>(
        &mut self,
        snapshot: &FullConnectionsSnapshot,
        now_unix: i64,
        mixed_port: u16,
        ne_overlay: &HashMap<u16, ActivityProcess>,
        loopback_resolver: F,
    ) -> TickWrite
    where
        F: FnOnce(&HashSet<u16>) -> HashMap<u16, AppIdentity>,
    {
        // 1. Global totals delta (first tick of a fresh tracker establishes baselines only;
        //    subsequent ticks handle core restart / counter decrease).
        let is_baseline_tick = self.last_totals.is_none();
        let (total_up_delta, total_down_delta) = match self.last_totals {
            Some((prev_up, prev_down)) => {
                let du = if snapshot.upload_total >= prev_up {
                    snapshot.upload_total - prev_up
                } else {
                    snapshot.upload_total
                };
                let dd = if snapshot.download_total >= prev_down {
                    snapshot.download_total - prev_down
                } else {
                    snapshot.download_total
                };
                (du, dd)
            }
            None => (0, 0),
        };
        self.last_totals = Some((snapshot.upload_total, snapshot.download_total));

        // 2. Collect unresolved new loopback ports (plus interpreter-only mihomo
        //    hits whose argv can promote e.g. `node` → `@openai/codex`) so
        //    libproc runs at most once per tick.
        let mut unresolved_loopback_ports: HashSet<u16> = HashSet::new();
        for conn in &snapshot.connections {
            if self.active.contains_key(&conn.id) {
                continue;
            }
            if resolve_ne_overlay(conn, ne_overlay).is_some() {
                continue;
            }
            let mihomo_resolved = resolve_mihomo_process(conn);
            let needs_argv = mihomo_resolved.is_some()
                && identity::is_interpreter_exe(&conn.process_path, &conn.process);
            if (mihomo_resolved.is_none() || needs_argv) && conn.is_loopback_source() {
                if let Some(port) = conn.source_port {
                    unresolved_loopback_ports.insert(port);
                }
            }
        }
        let loopback_map = if unresolved_loopback_ports.is_empty() {
            HashMap::new()
        } else {
            loopback_resolver(&unresolved_loopback_ports)
        };

        // 3. Account deltas and upsert active connections.
        let mut seen_ids: HashSet<String> = HashSet::with_capacity(snapshot.connections.len());
        let mut buckets: HashMap<BucketKey, (u64, u64)> = HashMap::new();
        let mut apps: HashMap<String, AppIdentity> = HashMap::new();
        let mut upserts: Vec<ConnectionUpsert> = Vec::new();

        for conn in &snapshot.connections {
            seen_ids.insert(conn.id.clone());
            let host = conn.normalized_host();
            let dest = conn.formatted_dest();
            let network = conn.formatted_network();
            let chain = conn.formatted_chain();
            let rule = conn.formatted_rule();
            let inbound =
                Inbound::from_mihomo(&conn.inbound_name, conn.inbound_port, mixed_port);

            if let Some(prev) = self.active.get_mut(&conn.id) {
                // Upgrade an earlier `unknown` only if NE overlay/mihomo later populated it.
                if prev.identity.is_unknown() {
                    if let Some(upgraded) = resolve_without_loopback(conn, ne_overlay) {
                        prev.identity = upgraded;
                    }
                }
                let du = if conn.upload >= prev.last_upload {
                    conn.upload - prev.last_upload
                } else {
                    conn.upload
                };
                let dd = if conn.download >= prev.last_download {
                    conn.download - prev.last_download
                } else {
                    conn.download
                };
                prev.last_upload = conn.upload;
                prev.last_download = conn.download;
                prev.cumulative_upload = prev.cumulative_upload.saturating_add(du);
                prev.cumulative_download = prev.cumulative_download.saturating_add(dd);
                prev.last_seen_unix = now_unix;

                let metadata_changed = prev.host != host
                    || prev.dest != dest
                    || prev.chain != chain
                    || prev.rule != rule;
                if metadata_changed {
                    prev.host = host.clone();
                    prev.dest = dest.clone();
                    prev.chain = chain.clone();
                    prev.rule = rule.clone();
                }

                if du > 0 || dd > 0 {
                    let bkey = BucketKey {
                        app: prev.identity.key.clone(),
                        host: prev.host.clone(),
                        chain: prev.chain.clone(),
                        inbound: prev.inbound,
                    };
                    let entry = buckets.entry(bkey).or_insert((0, 0));
                    entry.0 = entry.0.saturating_add(du);
                    entry.1 = entry.1.saturating_add(dd);
                    apps.entry(prev.identity.key.clone())
                        .or_insert_with(|| prev.identity.clone());
                }

                if du > 0 || dd > 0 || metadata_changed {
                    upserts.push(ConnectionUpsert {
                        id: conn.id.clone(),
                        app: prev.identity.key.clone(),
                        host: prev.host.clone(),
                        dest: prev.dest.clone(),
                        network: prev.network.clone(),
                        chain: prev.chain.clone(),
                        rule: prev.rule.clone(),
                        inbound: prev.inbound,
                        started_at: prev.started_at,
                        ended_at: None,
                        up: prev.cumulative_upload,
                        down: prev.cumulative_download,
                    });
                }
            } else {
                let id = resolve_ne_overlay(conn, ne_overlay)
                    .or_else(|| {
                        let mihomo = resolve_mihomo_process(conn);
                        let prefer_loopback_argv = mihomo.is_some()
                            && identity::is_interpreter_exe(&conn.process_path, &conn.process);
                        if prefer_loopback_argv {
                            conn.source_port
                                .and_then(|port| loopback_map.get(&port).cloned())
                                .or(mihomo)
                        } else {
                            mihomo.or_else(|| {
                                conn.source_port
                                    .and_then(|port| loopback_map.get(&port).cloned())
                            })
                        }
                    })
                    .unwrap_or_else(AppIdentity::unknown);
                let (du, dd) = if is_baseline_tick {
                    (0, 0)
                } else {
                    (conn.upload, conn.download)
                };
                let started_at = conn.start_unix().unwrap_or(now_unix);

                if du > 0 || dd > 0 {
                    let bkey = BucketKey {
                        app: id.key.clone(),
                        host: host.clone(),
                        chain: chain.clone(),
                        inbound,
                    };
                    let entry = buckets.entry(bkey).or_insert((0, 0));
                    entry.0 = entry.0.saturating_add(du);
                    entry.1 = entry.1.saturating_add(dd);
                }
                apps.entry(id.key.clone()).or_insert_with(|| id.clone());

                upserts.push(ConnectionUpsert {
                    id: conn.id.clone(),
                    app: id.key.clone(),
                    host: host.clone(),
                    dest: dest.clone(),
                    network: network.clone(),
                    chain: chain.clone(),
                    rule: rule.clone(),
                    inbound,
                    started_at,
                    ended_at: None,
                    up: conn.upload,
                    down: conn.download,
                });

                self.active.insert(
                    conn.id.clone(),
                    ActiveConn {
                        last_upload: conn.upload,
                        last_download: conn.download,
                        cumulative_upload: conn.upload,
                        cumulative_download: conn.download,
                        last_seen_unix: now_unix,
                        started_at,
                        identity: id,
                        inbound,
                        host,
                        dest,
                        network,
                        chain,
                        rule,
                    },
                );
            }
        }

        // 4. Mark disappeared connections as closed at their last-seen timestamp.
        let mut closes: Vec<ConnectionClose> = Vec::new();
        self.active.retain(|id, state| {
            if seen_ids.contains(id) {
                true
            } else {
                closes.push(ConnectionClose {
                    id: id.clone(),
                    ended_at: state.last_seen_unix,
                });
                false
            }
        });

        let bucket_deltas = buckets
            .into_iter()
            .map(|(k, (up, down))| BucketDelta {
                app: k.app,
                host: k.host,
                chain: k.chain,
                inbound: k.inbound,
                up,
                down,
            })
            .collect();

        TickWrite {
            minute: floor_minute(now_unix),
            now_unix,
            bucket_deltas,
            total_up_delta,
            total_down_delta,
            apps: apps.into_values().collect(),
            upserts,
            closes,
        }
    }

    /// Closes all active connections (e.g., when mihomo stops) and resets the total baseline.
    pub fn reset_on_disconnect(&mut self) -> Vec<ConnectionClose> {
        self.last_totals = None;
        self.active
            .drain()
            .map(|(id, state)| ConnectionClose {
                id,
                ended_at: state.last_seen_unix,
            })
            .collect()
    }
}

fn resolve_ne_overlay(
    conn: &ConnectionSample,
    ne_overlay: &HashMap<u16, ActivityProcess>,
) -> Option<AppIdentity> {
    let port = conn.source_port?;
    let hit = ne_overlay.get(&port)?;
    let display = hit.display.trim();
    if !display.is_empty() && display != "—" {
        Some(identity::resolve_from_name(display, &hit.matcher))
    } else {
        None
    }
}

fn resolve_mihomo_process(conn: &ConnectionSample) -> Option<AppIdentity> {
    let path = conn.process_path.trim();
    if !path.is_empty() {
        return Some(identity::resolve_from_process(path, &[]));
    }
    let proc_name = conn.process.trim();
    if !proc_name.is_empty() {
        return Some(identity::resolve_from_name(proc_name, ""));
    }
    None
}

fn resolve_without_loopback(
    conn: &ConnectionSample,
    ne_overlay: &HashMap<u16, ActivityProcess>,
) -> Option<AppIdentity> {
    resolve_ne_overlay(conn, ne_overlay).or_else(|| resolve_mihomo_process(conn))
}

fn run_loop() {
    crate::process::set_thread_utility_qos();

    let mut store = match TrafficStore::open_default_writer() {
        Ok(store) => store,
        Err(err) => {
            log::warn(
                "traffic",
                format!("traffic collector disabled (cannot open writer): {err:#}"),
            );
            return;
        }
    };
    log::info("traffic", "traffic collector started");

    let supervisor = Supervisor::shared();
    let mut tracker = DeltaTracker::new();
    let mut synced_stale = false;
    let mut idle_ticks: u32 = 0;
    let mut consecutive_fetch_errors: u32 = 0;

    loop {
        let Some(runtime) = supervisor.runtime_identity() else {
            if tracker.has_active() {
                let closes = tracker.reset_on_disconnect();
                if let Err(err) = store.close_connections(&closes) {
                    log::warn("traffic", format!("close connections on disconnect failed: {err:#}"));
                }
            } else {
                tracker.last_totals = None;
            }
            idle_ticks = 0;
            std::thread::sleep(IDLE_POLL_INTERVAL);
            continue;
        };

        let mixed_port = runtime.mixed_port;
        let system_extension = supervisor.applied_system_extension();
        let snapshot = match fetch_full_connections(mixed_port) {
            Ok(snap) => {
                consecutive_fetch_errors = 0;
                snap
            }
            Err(err) => {
                consecutive_fetch_errors = consecutive_fetch_errors.saturating_add(1);
                if consecutive_fetch_errors == 1 {
                    log::warn("traffic", format!("fetch /connections failed: {err:#}"));
                }
                std::thread::sleep(ACTIVE_POLL_INTERVAL);
                continue;
            }
        };

        let now_unix = now_unix_secs();

        if !synced_stale {
            let live_ids: HashSet<String> =
                snapshot.connections.iter().map(|c| c.id.clone()).collect();
            if let Err(err) = store.close_stale_open_connections(&live_ids, now_unix) {
                log::warn("traffic", format!("close stale connections failed: {err:#}"));
            }
            synced_stale = true;
        }

        let ne_overlay = if system_extension && !snapshot.connections.is_empty() {
            let ports: Vec<u16> = snapshot
                .connections
                .iter()
                .filter_map(|c| c.source_port)
                .collect();
            crate::network_extension::lookup_activity_processes(true, &ports)
        } else {
            HashMap::new()
        };

        let core_pid = supervisor.core_pid();
        let tick = tracker.process_tick(
            &snapshot,
            now_unix,
            mixed_port,
            &ne_overlay,
            |unresolved_ports| {
                let mut exclude = Vec::with_capacity(2);
                if let Some(pid) = core_pid {
                    exclude.push(pid);
                }
                attribution::resolve_loopback_ports(unresolved_ports, &exclude, None)
            },
        );

        if let Err(err) = store.record_tick(&tick) {
            log::warn("traffic", format!("record tick failed: {err:#}"));
        }
        if let Err(err) = store.prune_if_due(now_unix) {
            log::warn("traffic", format!("retention prune failed: {err:#}"));
        }

        if snapshot.connections.is_empty() {
            idle_ticks = idle_ticks.saturating_add(1);
        } else {
            idle_ticks = 0;
        }

        let sleep_for = if idle_ticks >= IDLE_TICKS_BEFORE_BACKOFF {
            IDLE_POLL_INTERVAL
        } else {
            ACTIVE_POLL_INTERVAL
        };
        std::thread::sleep(sleep_for);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::traffic::model::AgentKind;
    use std::cell::Cell;

    fn sample_conn(id: &str, up: u64, down: u64, src_ip: &str, src_port: u16) -> ConnectionSample {
        ConnectionSample {
            id: id.into(),
            upload: up,
            download: down,
            host: "api.anthropic.com".into(),
            destination_ip: "160.79.104.10".into(),
            destination_port: Some(443),
            network: "tcp".into(),
            chains: vec!["JP".into(), "PROXY".into()],
            rule: "MATCH".into(),
            rule_payload: String::new(),
            source_ip: src_ip.into(),
            source_port: Some(src_port),
            inbound_port: Some(7890),
            inbound_name: "myproxy-mixed".into(),
            process: String::new(),
            process_path: String::new(),
            start: "2026-12-25T15:00:00Z".into(),
        }
    }

    #[test]
    fn parses_full_connections_without_truncating_and_handles_port_types() {
        let mut items = Vec::new();
        for i in 0..250 {
            let port_val = if i % 2 == 0 {
                format!("\"{}\"", 30_000 + i)
            } else {
                format!("{}", 30_000 + i)
            };
            items.push(format!(
                r#"{{"id":"id-{i}","upload":{i},"download":{},"start":"2026-12-25T15:00:00Z","chains":["JP","PROXY"],"rule":"DomainSuffix","rulePayload":"anthropic.com","metadata":{{"network":"tcp","host":"api.anthropic.com","destinationIP":"1.2.3.4","destinationPort":"443","sourceIP":"127.0.0.1","sourcePort":{port_val},"inboundPort":7890,"inboundName":"myproxy-mixed","process":"","processPath":""}}}}"#,
                i * 2
            ));
        }
        let body = format!(
            r#"{{"uploadTotal":10000,"downloadTotal":20000,"connections":[{}]}}"#,
            items.join(",")
        );
        let snap = parse_full_connections(body.as_bytes()).unwrap();
        assert_eq!(snap.upload_total, 10_000);
        assert_eq!(snap.download_total, 20_000);
        assert_eq!(snap.connections.len(), 250);
        assert_eq!(snap.connections[0].source_ip, "127.0.0.1");
        assert_eq!(snap.connections[0].source_port, Some(30_000));
        assert_eq!(snap.connections[1].source_port, Some(30_001));
        assert_eq!(snap.connections[0].inbound_name, "myproxy-mixed");
        assert_eq!(snap.connections[0].formatted_rule(), "DomainSuffix(anthropic.com)");
    }

    #[test]
    fn delta_accounting_baselines_first_tick_then_tracks_growth_new_conns_reset_and_close() {
        let mut tracker = DeltaTracker::new();
        let ne = HashMap::new();
        let loopback_calls = Cell::new(0usize);

        let claude_id = AppIdentity {
            key: "/Users/alice/.local/share/claude".into(),
            label: "claude".into(),
            path: "/Users/alice/.local/share/claude".into(),
            agent: Some(AgentKind::Claude),
        };
        let codex_id = AppIdentity {
            key: "node:@openai/codex".into(),
            label: "@openai/codex".into(),
            path: "/opt/homebrew/lib/node_modules/@openai/codex/bin/codex.js".into(),
            agent: Some(AgentKind::Codex),
        };

        // Tick 1 (baseline): pre-existing core totals + connection -> 0 totals delta and
        // 0 bucket delta, while connection upsert preserves real current counters for replay.
        let snap1 = FullConnectionsSnapshot {
            upload_total: 10_000_000,
            download_total: 40_000_000,
            connections: vec![sample_conn("c1", 800, 3500, "127.0.0.1", 51234)],
        };
        let t1 = tracker.process_tick(&snap1, 1_735_142_410, 7890, &ne, |ports| {
            loopback_calls.set(loopback_calls.get() + 1);
            assert!(ports.contains(&51234));
            let mut m = HashMap::new();
            m.insert(51234, claude_id.clone());
            m
        });
        assert_eq!(loopback_calls.get(), 1);
        assert_eq!(t1.total_up_delta, 0);
        assert_eq!(t1.total_down_delta, 0);
        assert!(t1.bucket_deltas.is_empty());
        assert_eq!(t1.upserts.len(), 1);
        assert_eq!(t1.upserts[0].id, "c1");
        assert_eq!(t1.upserts[0].app, claude_id.key);
        assert_eq!(t1.upserts[0].up, 800);
        assert_eq!(t1.upserts[0].down, 3500);
        assert!(t1.closes.is_empty());

        // Tick 2: c1 grows -> only delta recorded (cached identity, not re-resolved);
        // c2 is newly seen on tick 2 -> counts its full counters.
        let snap2 = FullConnectionsSnapshot {
            upload_total: 10_000_700,
            download_total: 40_002_500,
            connections: vec![
                sample_conn("c1", 1200, 5000, "127.0.0.1", 51234),
                sample_conn("c2", 250, 900, "127.0.0.1", 51235),
            ],
        };
        let t2 = tracker.process_tick(&snap2, 1_735_142_412, 7890, &ne, |ports| {
            loopback_calls.set(loopback_calls.get() + 1);
            assert!(!ports.contains(&51234));
            assert!(ports.contains(&51235));
            let mut m = HashMap::new();
            m.insert(51235, codex_id.clone());
            m
        });
        assert_eq!(loopback_calls.get(), 2);
        assert_eq!(t2.total_up_delta, 700);
        assert_eq!(t2.total_down_delta, 2500);
        let deltas_by_app: HashMap<&str, (u64, u64)> = t2
            .bucket_deltas
            .iter()
            .map(|d| (d.app.as_str(), (d.up, d.down)))
            .collect();
        assert_eq!(deltas_by_app[claude_id.key.as_str()], (400, 1500));
        assert_eq!(deltas_by_app[codex_id.key.as_str()], (250, 900));
        let upserts_by_id: HashMap<&str, (u64, u64)> = t2
            .upserts
            .iter()
            .map(|u| (u.id.as_str(), (u.up, u.down)))
            .collect();
        assert_eq!(upserts_by_id["c1"], (1200, 5000));
        assert_eq!(upserts_by_id["c2"], (250, 900));

        // Tick 3: counter reset/decrease (e.g., core restarted) -> treat current as delta.
        let snap3 = FullConnectionsSnapshot {
            upload_total: 300,
            download_total: 700,
            connections: vec![sample_conn("c1", 250, 600, "127.0.0.1", 51234)],
        };
        let t3 = tracker.process_tick(&snap3, 1_735_142_414, 7890, &ne, |_| HashMap::new());
        assert_eq!(t3.total_up_delta, 300);
        assert_eq!(t3.total_down_delta, 700);
        assert_eq!(t3.bucket_deltas.len(), 1);
        assert_eq!(t3.bucket_deltas[0].up, 250);
        assert_eq!(t3.bucket_deltas[0].down, 600);
        assert_eq!(
            t3.closes,
            vec![ConnectionClose {
                id: "c2".into(),
                ended_at: 1_735_142_412,
            }]
        );

        // Tick 4: c1 disappears -> closed at last_seen (1_735_142_414).
        let snap4 = FullConnectionsSnapshot {
            upload_total: 350,
            download_total: 800,
            connections: vec![],
        };
        let t4 = tracker.process_tick(&snap4, 1_735_142_416, 7890, &ne, |_| HashMap::new());
        assert_eq!(t4.total_up_delta, 50);
        assert_eq!(t4.total_down_delta, 100);
        assert!(t4.bucket_deltas.is_empty());
        assert_eq!(
            t4.closes,
            vec![ConnectionClose {
                id: "c1".into(),
                ended_at: 1_735_142_414,
            }]
        );
    }

    #[test]
    fn reset_on_disconnect_baselines_again_on_reconnect() {
        let mut tracker = DeltaTracker::new();
        let ne = HashMap::new();

        // Establish initial baseline and a tracked connection.
        let snap1 = FullConnectionsSnapshot {
            upload_total: 5000,
            download_total: 10_000,
            connections: vec![sample_conn("c1", 500, 1000, "192.168.1.5", 40001)],
        };
        let t1 = tracker.process_tick(&snap1, 1_735_142_410, 7890, &ne, |_| HashMap::new());
        assert_eq!(t1.total_up_delta, 0);
        assert_eq!(t1.total_down_delta, 0);
        assert!(t1.bucket_deltas.is_empty());

        // Disconnect resets active connections and totals baseline.
        let closes = tracker.reset_on_disconnect();
        assert_eq!(
            closes,
            vec![ConnectionClose {
                id: "c1".into(),
                ended_at: 1_735_142_410,
            }]
        );
        assert!(!tracker.has_active());

        // Reconnect first tick: baselines again (no spike in totals or buckets),
        // while connection upsert keeps real current counters.
        let snap2 = FullConnectionsSnapshot {
            upload_total: 900_000,
            download_total: 3_000_000,
            connections: vec![sample_conn("c-re", 12_000, 34_000, "192.168.1.5", 40002)],
        };
        let t2 = tracker.process_tick(&snap2, 1_735_142_500, 7890, &ne, |_| HashMap::new());
        assert_eq!(t2.total_up_delta, 0);
        assert_eq!(t2.total_down_delta, 0);
        assert!(t2.bucket_deltas.is_empty());
        assert_eq!(t2.upserts.len(), 1);
        assert_eq!(t2.upserts[0].id, "c-re");
        assert_eq!(t2.upserts[0].up, 12_000);
        assert_eq!(t2.upserts[0].down, 34_000);

        // Next tick after reconnect: growth on c-re + new c-new both count normally.
        let snap3 = FullConnectionsSnapshot {
            upload_total: 900_600,
            download_total: 3_001_500,
            connections: vec![
                sample_conn("c-re", 12_200, 34_500, "192.168.1.5", 40002),
                sample_conn("c-new", 400, 1000, "192.168.1.5", 40003),
            ],
        };
        let t3 = tracker.process_tick(&snap3, 1_735_142_502, 7890, &ne, |_| HashMap::new());
        assert_eq!(t3.total_up_delta, 600);
        assert_eq!(t3.total_down_delta, 1500);
        assert_eq!(t3.bucket_deltas.len(), 1);
        assert_eq!(t3.bucket_deltas[0].up, 600);
        assert_eq!(t3.bucket_deltas[0].down, 1500);
    }

    #[test]
    fn attribution_priority_prefers_ne_overlay_over_mihomo_over_loopback() {
        let mut tracker = DeltaTracker::new();
        let mut ne = HashMap::new();
        ne.insert(
            40001,
            ActivityProcess {
                display: "Safari".into(),
                matcher: "com.apple.Safari".into(),
            },
        );

        let mut c_ne = sample_conn("c-ne", 10, 20, "127.0.0.1", 40001);
        c_ne.process = "MyproxyNetworkExtension".into();
        c_ne.inbound_name = "myproxy-network-extension-socks-ipv4".into();

        let mut c_mihomo = sample_conn("c-mihomo", 30, 40, "127.0.0.1", 40002);
        c_mihomo.process_path = "/opt/homebrew/bin/codex".into();

        let c_unknown = sample_conn("c-unk", 50, 60, "192.168.1.50", 40003);

        let snap = FullConnectionsSnapshot {
            upload_total: 90,
            download_total: 120,
            connections: vec![c_ne, c_mihomo, c_unknown],
        };

        let loopback_called = Cell::new(false);
        let tick = tracker.process_tick(&snap, 1_735_142_420, 7890, &ne, |_| {
            loopback_called.set(true);
            HashMap::new()
        });
        assert!(!loopback_called.get());

        let by_id: HashMap<&str, &str> = tick
            .upserts
            .iter()
            .map(|u| (u.id.as_str(), u.app.as_str()))
            .collect();
        assert_eq!(by_id["c-ne"], "com.apple.safari");
        assert_eq!(by_id["c-mihomo"], "/opt/homebrew/bin/codex");
        assert_eq!(by_id["c-unk"], "unknown");
    }

    #[test]
    fn loopback_enriches_interpreter_mihomo_hit_with_argv_and_falls_back_cleanly() {
        let mut tracker = DeltaTracker::new();
        let ne = HashMap::new();

        let mut c_node_codex = sample_conn("c-codex", 100, 200, "127.0.0.1", 41001);
        c_node_codex.process = "node".into();
        c_node_codex.process_path = "/opt/homebrew/bin/node".into();

        let mut c_node_gone = sample_conn("c-gone", 50, 60, "127.0.0.1", 41002);
        c_node_gone.process = "node".into();
        c_node_gone.process_path = "/opt/homebrew/bin/node".into();

        let snap = FullConnectionsSnapshot {
            upload_total: 150,
            download_total: 260,
            connections: vec![c_node_codex, c_node_gone],
        };

        let tick = tracker.process_tick(&snap, 1_735_142_500, 7890, &ne, |ports| {
            assert!(ports.contains(&41001));
            assert!(ports.contains(&41002));
            let mut m = HashMap::new();
            m.insert(
                41001,
                identity::resolve_from_process(
                    "/opt/homebrew/bin/node",
                    &[
                        "node".into(),
                        "/opt/homebrew/lib/node_modules/@openai/codex/bin/codex.js".into(),
                    ],
                ),
            );
            m
        });

        let by_id: HashMap<&str, &str> = tick
            .upserts
            .iter()
            .map(|u| (u.id.as_str(), u.app.as_str()))
            .collect();
        assert_eq!(by_id["c-codex"], "node:@openai/codex");
        assert_eq!(by_id["c-gone"], "/opt/homebrew/bin/node");
    }
}
