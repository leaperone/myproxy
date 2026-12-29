use std::cmp::{Ordering, Reverse};
use std::collections::{BinaryHeap, HashMap, HashSet};
use std::net::IpAddr;
use std::path::Path;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering as AtomicOrdering};
use std::sync::{LazyLock, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::{bail, Context, Result};
use serde::de::{self, DeserializeSeed, Deserializer, MapAccess, SeqAccess, Visitor};
use serde::Deserialize;
use serde_json::Value;

use crate::endpoints::{controller_port, CONTROLLER_SECRET};
use crate::log;
use crate::paths;
use crate::strategy::{Strategy, GLOBAL_GROUP};

const FETCH_TIMEOUT: Duration = Duration::from_millis(800);
const PROBE_TIMEOUT: Duration = Duration::from_secs(4);
pub const UI_CONNECTION_CAP: usize = 200;

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TrafficSnapshot {
    pub connections: Vec<LiveConnection>,
    pub connection_count: usize,
    pub upload_total: u64,
    pub download_total: u64,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct TrafficTotals {
    pub upload_total: u64,
    pub download_total: u64,
    pub connection_count: usize,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LiveConnection {
    pub id: String,
    pub process: String,
    pub app_matcher: String,
    pub destination: String,
    pub destination_host: String,
    pub destination_ip: String,
    pub network: String,
    pub chain: String,
    pub upload: u64,
    pub download: u64,
    pub duration: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DomesticCandidate {
    pub key: String,
    pub destination: String,
    pub host: String,
    pub ip: String,
    pub process: String,
    pub bytes: u64,
    pub connections: usize,
    pub reason: String,
}

/// Returns high-confidence candidates only. A country IP database is owned by
/// Mihomo, so raw IPs without a hostname are deliberately left unclassified.
pub fn domestic_candidates(connections: &[LiveConnection]) -> Vec<DomesticCandidate> {
    let mut grouped: HashMap<String, DomesticCandidate> = HashMap::new();
    for connection in connections {
        if connection.is_direct() {
            continue;
        }
        let Some((key, reason)) = domestic_evidence(connection) else {
            continue;
        };
        let entry = grouped.entry(key.clone()).or_insert_with(|| DomesticCandidate {
            key,
            destination: connection.destination.clone(),
            host: connection.destination_host.clone(),
            ip: connection.destination_ip.clone(),
            process: connection.process.clone(),
            bytes: 0,
            connections: 0,
            reason,
        });
        entry.bytes = entry
            .bytes
            .saturating_add(connection.upload.saturating_add(connection.download));
        entry.connections += 1;
        if entry.process != connection.process && !connection.process.is_empty() {
            entry.process = "多个应用".into();
        }
    }
    let mut result: Vec<_> = grouped.into_values().collect();
    result.sort_by(|a, b| b.bytes.cmp(&a.bytes).then_with(|| a.key.cmp(&b.key)));
    result
}

/// Bare IP flows cannot be assigned a country from the controller payload
/// alone. Keep them visible as investigation candidates without calling them
/// domestic traffic.
pub fn unresolved_ip_candidates(connections: &[LiveConnection]) -> Vec<DomesticCandidate> {
    let mut grouped: HashMap<String, DomesticCandidate> = HashMap::new();
    for connection in connections {
        if connection.is_direct()
            || !connection.destination_host.trim().is_empty()
            || connection.destination_ip.parse::<IpAddr>().is_err()
        {
            continue;
        }
        let key = connection.destination_ip.clone();
        let entry = grouped.entry(key.clone()).or_insert_with(|| DomesticCandidate {
            key,
            destination: connection.destination.clone(),
            host: String::new(),
            ip: connection.destination_ip.clone(),
                process: connection.process.clone(),
            bytes: 0,
            connections: 0,
            reason: "裸 IP，需 GeoIP 证据".into(),
        });
        entry.bytes = entry
            .bytes
            .saturating_add(connection.upload.saturating_add(connection.download));
        entry.connections += 1;
    }
    let mut result: Vec<_> = grouped.into_values().collect();
    result.sort_by(|a, b| b.bytes.cmp(&a.bytes).then_with(|| a.key.cmp(&b.key)));
    result
}

fn domestic_evidence(connection: &LiveConnection) -> Option<(String, String)> {
    let host = connection.destination_host.trim().trim_end_matches('.').to_ascii_lowercase();
    if host.is_empty() {
        return None;
    }
    // shortcut: curated high-confidence domains, upgrade when a local GeoIP/geosite reader exists.
    const DOMAINS: &[&str] = &[
        "baidu.com", "bilibili.com", "bilivideo.com", "hdslb.com", "qq.com",
        "wechat.com", "weixin.qq.com", "taobao.com", "tmall.com", "jd.com",
        "aliyun.com", "tencent.com", "douyin.com", "douban.com", "weibo.com",
        "zhihu.com", "xiaohongshu.com", "163.com", "126.com", "mi.com",
    ];
    if DOMAINS.iter().any(|suffix| {
        host.strip_suffix(suffix)
            .is_some_and(|prefix| prefix.is_empty() || prefix.ends_with('.'))
    }) {
        return Some((host, "已知中国大陆服务域名".into()));
    }
    None
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConnectionColumn {
    Process,
    Destination,
    Network,
    Chain,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConnectionFilters {
    pub process: Option<String>,
    pub destination: Option<String>,
    pub network: Option<String>,
    pub chain: Option<String>,
    pub show_direct: bool,
}

impl Default for ConnectionFilters {
    fn default() -> Self {
        Self {
            process: None,
            destination: None,
            network: None,
            chain: None,
            show_direct: false,
        }
    }
}

impl ConnectionFilters {
    pub fn column(&self, column: ConnectionColumn) -> Option<&str> {
        match column {
            ConnectionColumn::Process => self.process.as_deref(),
            ConnectionColumn::Destination => self.destination.as_deref(),
            ConnectionColumn::Network => self.network.as_deref(),
            ConnectionColumn::Chain => self.chain.as_deref(),
        }
    }

    pub fn set_column(&mut self, column: ConnectionColumn, value: Option<String>) {
        match column {
            ConnectionColumn::Process => self.process = value,
            ConnectionColumn::Destination => self.destination = value,
            ConnectionColumn::Network => self.network = value,
            ConnectionColumn::Chain => self.chain = value,
        }
    }

    pub fn has_column_filter(&self) -> bool {
        self.process.is_some()
            || self.destination.is_some()
            || self.network.is_some()
            || self.chain.is_some()
    }

    pub fn clear_columns(&mut self) {
        self.process = None;
        self.destination = None;
        self.network = None;
        self.chain = None;
    }

    pub fn matches(&self, conn: &LiveConnection) -> bool {
        self.matches_except(conn, None)
    }

    pub fn matches_except(&self, conn: &LiveConnection, skip: Option<ConnectionColumn>) -> bool {
        if !self.show_direct && conn.is_direct() {
            return false;
        }
        if skip != Some(ConnectionColumn::Process) {
            if let Some(value) = &self.process {
                if conn.process != *value {
                    return false;
                }
            }
        }
        if skip != Some(ConnectionColumn::Destination) {
            if let Some(value) = &self.destination {
                if conn.destination != *value {
                    return false;
                }
            }
        }
        if skip != Some(ConnectionColumn::Network) {
            if let Some(value) = &self.network {
                if conn.network != *value {
                    return false;
                }
            }
        }
        if skip != Some(ConnectionColumn::Chain) {
            if let Some(value) = &self.chain {
                if conn.chain != *value {
                    return false;
                }
            }
        }
        true
    }
}

impl LiveConnection {
    pub fn is_direct(&self) -> bool {
        chain_has_direct(&self.chain)
    }

    pub fn column_value(&self, column: ConnectionColumn) -> &str {
        match column {
            ConnectionColumn::Process => &self.process,
            ConnectionColumn::Destination => &self.destination,
            ConnectionColumn::Network => &self.network,
            ConnectionColumn::Chain => &self.chain,
        }
    }
}

pub fn chain_has_direct(chain: &str) -> bool {
    chain
        .split(" → ")
        .any(|hop| hop.eq_ignore_ascii_case("DIRECT"))
}

pub fn filter_connections<'a>(
    connections: &'a [LiveConnection],
    filters: &ConnectionFilters,
) -> Vec<&'a LiveConnection> {
    connections
        .iter()
        .filter(|conn| filters.matches(conn))
        .collect()
}

pub fn connection_column_values(
    connections: &[LiveConnection],
    filters: &ConnectionFilters,
    column: ConnectionColumn,
) -> Vec<String> {
    let mut values: Vec<String> = connections
        .iter()
        .filter(|conn| filters.matches_except(conn, Some(column)))
        .map(|conn| conn.column_value(column).to_string())
        .collect();
    values.sort();
    values.dedup();
    values
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LiveGroup {
    pub name: String,
    pub kind: String,
    pub now: String,
    pub members: Vec<LiveMember>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LiveMember {
    pub name: String,
    pub delay: Option<u32>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LiveNeed {
    Rows,
    Totals,
}

#[derive(Clone, Debug, Default)]
pub struct LiveSnapshot {
    pub traffic: TrafficSnapshot,
    pub groups: Vec<LiveGroup>,
    pub fetched_rows: bool,
    pub traffic_error: Option<String>,
}

static LAST_GROUP_SELECTIONS: LazyLock<Mutex<HashMap<String, String>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));
static LAST_CONNECTION_COUNT: AtomicUsize = AtomicUsize::new(0);
static LAST_CONNECTION_SEEN_MS: AtomicU64 = AtomicU64::new(0);
static SINGLE_PROXY_FALLBACKS: AtomicU64 = AtomicU64::new(0);

pub(crate) fn single_proxy_fallback_count() -> u64 {
    SINGLE_PROXY_FALLBACKS.load(AtomicOrdering::Relaxed)
}

/// Returns a recently observed connection count when fresh within `max_age`,
/// letting periodic resource sampling avoid triggering a multi-MB `/connections`
/// serialization when the UI or another poll already measured it.
pub fn recent_connection_count(max_age: Duration) -> Option<usize> {
    let seen = LAST_CONNECTION_SEEN_MS.load(AtomicOrdering::Acquire);
    if seen == 0 {
        return None;
    }
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()?
        .as_millis() as u64;
    let age_ms = now.saturating_sub(seen);
    (age_ms <= max_age.as_millis() as u64).then(|| LAST_CONNECTION_COUNT.load(AtomicOrdering::Relaxed))
}

fn record_connection_count(count: usize) {
    LAST_CONNECTION_COUNT.store(count, AtomicOrdering::Relaxed);
    if let Ok(d) = SystemTime::now().duration_since(UNIX_EPOCH) {
        LAST_CONNECTION_SEEN_MS.store(d.as_millis() as u64, AtomicOrdering::Release);
    }
}

#[derive(Deserialize)]
struct TotalsResponse {
    #[serde(default, rename = "uploadTotal")]
    upload_total: u64,
    #[serde(default, rename = "downloadTotal")]
    download_total: u64,
    #[serde(default, deserialize_with = "count_seq")]
    connections: usize,
}

#[derive(Default)]
struct TopConnections {
    total: usize,
    top: Vec<RawConnection>,
}

#[derive(Deserialize)]
struct ConnectionsResponse {
    #[serde(default, rename = "uploadTotal")]
    upload_total: u64,
    #[serde(default, rename = "downloadTotal")]
    download_total: u64,
    #[serde(default, deserialize_with = "deserialize_top_connections")]
    connections: TopConnections,
}

#[derive(Default)]
struct RawConnection {
    id: String,
    metadata: RawMetadata,
    upload: u64,
    download: u64,
    start: String,
    chains: Vec<String>,
    /// Reusable pool of cleared String buffers for `chains` so discarded
    /// connections perform zero heap allocations while streaming.
    chains_pool: Vec<String>,
}

impl RawConnection {
    fn total_bytes(&self) -> u64 {
        self.upload.saturating_add(self.download)
    }

    fn reset(&mut self) {
        self.id.clear();
        self.metadata.reset();
        self.upload = 0;
        self.download = 0;
        self.start.clear();
        while let Some(mut s) = self.chains.pop() {
            s.clear();
            self.chains_pool.push(s);
        }
    }
}

#[derive(Default)]
enum RawNetwork {
    #[default]
    Empty,
    Tcp,
    Udp,
    Other(String),
}

impl RawNetwork {
    fn to_display(&self) -> String {
        match self {
            Self::Empty => "—".into(),
            Self::Tcp => "TCP".into(),
            Self::Udp => "UDP".into(),
            Self::Other(s) => s.to_ascii_uppercase(),
        }
    }
}

#[derive(Default)]
struct RawMetadata {
    network: RawNetwork,
    host: String,
    destination_ip: String,
    destination_port: Option<u16>,
    source_port: Option<u16>,
    process: String,
    process_path: String,
}

impl RawMetadata {
    fn reset(&mut self) {
        self.network = RawNetwork::Empty;
        self.host.clear();
        self.destination_ip.clear();
        self.destination_port = None;
        self.source_port = None;
        self.process.clear();
        self.process_path.clear();
    }
}

struct StrIntoSeed<'a>(&'a mut String);

impl<'de> DeserializeSeed<'de> for StrIntoSeed<'_> {
    type Value = ();
    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<(), D::Error> {
        struct V<'a>(&'a mut String);
        impl<'de> Visitor<'de> for V<'_> {
            type Value = ();
            fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
                f.write_str("string")
            }
            fn visit_str<E: de::Error>(self, v: &str) -> Result<(), E> {
                self.0.clear();
                self.0.push_str(v);
                Ok(())
            }
            fn visit_unit<E: de::Error>(self) -> Result<(), E> {
                self.0.clear();
                Ok(())
            }
            fn visit_none<E: de::Error>(self) -> Result<(), E> {
                self.0.clear();
                Ok(())
            }
        }
        deserializer.deserialize_any(V(self.0))
    }
}

struct NetworkIntoSeed<'a>(&'a mut RawNetwork);

impl<'de> DeserializeSeed<'de> for NetworkIntoSeed<'_> {
    type Value = ();
    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<(), D::Error> {
        struct V<'a>(&'a mut RawNetwork);
        impl<'de> Visitor<'de> for V<'_> {
            type Value = ();
            fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
                f.write_str("network protocol string")
            }
            fn visit_str<E: de::Error>(self, v: &str) -> Result<(), E> {
                *self.0 = if v.is_empty() {
                    RawNetwork::Empty
                } else if v.eq_ignore_ascii_case("tcp") {
                    RawNetwork::Tcp
                } else if v.eq_ignore_ascii_case("udp") {
                    RawNetwork::Udp
                } else {
                    RawNetwork::Other(v.to_string())
                };
                Ok(())
            }
            fn visit_unit<E: de::Error>(self) -> Result<(), E> {
                *self.0 = RawNetwork::Empty;
                Ok(())
            }
            fn visit_none<E: de::Error>(self) -> Result<(), E> {
                *self.0 = RawNetwork::Empty;
                Ok(())
            }
        }
        deserializer.deserialize_any(V(self.0))
    }
}

struct ChainsIntoSeed<'a> {
    chains: &'a mut Vec<String>,
    pool: &'a mut Vec<String>,
}

impl<'de> DeserializeSeed<'de> for ChainsIntoSeed<'_> {
    type Value = ();
    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<(), D::Error> {
        struct V<'a> {
            chains: &'a mut Vec<String>,
            pool: &'a mut Vec<String>,
        }
        impl<'de> Visitor<'de> for V<'_> {
            type Value = ();
            fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
                f.write_str("chains array")
            }
            fn visit_unit<E: de::Error>(self) -> Result<(), E> {
                Ok(())
            }
            fn visit_none<E: de::Error>(self) -> Result<(), E> {
                Ok(())
            }
            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<(), A::Error> {
                while let Some(mut s) = self.chains.pop() {
                    s.clear();
                    self.pool.push(s);
                }
                loop {
                    let mut buf = self.pool.pop().unwrap_or_default();
                    if seq.next_element_seed(StrIntoSeed(&mut buf))?.is_some() {
                        self.chains.push(buf);
                    } else {
                        self.pool.push(buf);
                        break;
                    }
                }
                Ok(())
            }
        }
        deserializer.deserialize_any(V {
            chains: self.chains,
            pool: self.pool,
        })
    }
}

struct MetadataIntoSeed<'a>(&'a mut RawMetadata);

impl<'de> DeserializeSeed<'de> for MetadataIntoSeed<'_> {
    type Value = ();
    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<(), D::Error> {
        struct V<'a>(&'a mut RawMetadata);
        impl<'de> Visitor<'de> for V<'_> {
            type Value = ();
            fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
                f.write_str("connection metadata object")
            }
            fn visit_unit<E: de::Error>(self) -> Result<(), E> {
                Ok(())
            }
            fn visit_none<E: de::Error>(self) -> Result<(), E> {
                Ok(())
            }
            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<(), A::Error> {
                enum Field {
                    Network,
                    Host,
                    DestinationIP,
                    DestinationPort,
                    SourcePort,
                    Process,
                    ProcessPath,
                    Ignore,
                }
                impl<'de> Deserialize<'de> for Field {
                    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
                        struct F;
                        impl<'de> Visitor<'de> for F {
                            type Value = Field;
                            fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
                                f.write_str("metadata field name")
                            }
                            fn visit_str<E: de::Error>(self, v: &str) -> Result<Field, E> {
                                Ok(match v {
                                    "network" => Field::Network,
                                    "host" => Field::Host,
                                    "destinationIP" => Field::DestinationIP,
                                    "destinationPort" => Field::DestinationPort,
                                    "sourcePort" => Field::SourcePort,
                                    "process" => Field::Process,
                                    "processPath" => Field::ProcessPath,
                                    _ => Field::Ignore,
                                })
                            }
                        }
                        d.deserialize_identifier(F)
                    }
                }
                while let Some(field) = map.next_key::<Field>()? {
                    match field {
                        Field::Network => map.next_value_seed(NetworkIntoSeed(&mut self.0.network))?,
                        Field::Host => map.next_value_seed(StrIntoSeed(&mut self.0.host))?,
                        Field::DestinationIP => {
                            map.next_value_seed(StrIntoSeed(&mut self.0.destination_ip))?
                        }
                        Field::DestinationPort => {
                            self.0.destination_port = map.next_value_seed(PortSeed)?;
                        }
                        Field::SourcePort => {
                            self.0.source_port = map.next_value_seed(PortSeed)?;
                        }
                        Field::Process => map.next_value_seed(StrIntoSeed(&mut self.0.process))?,
                        Field::ProcessPath => {
                            map.next_value_seed(StrIntoSeed(&mut self.0.process_path))?
                        }
                        Field::Ignore => {
                            let _: de::IgnoredAny = map.next_value()?;
                        }
                    }
                }
                Ok(())
            }
        }
        deserializer.deserialize_any(V(self.0))
    }
}

struct PortSeed;

impl<'de> DeserializeSeed<'de> for PortSeed {
    type Value = Option<u16>;
    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<Option<u16>, D::Error> {
        deserialize_port(deserializer)
    }
}

struct RawConnectionIntoSeed<'a>(&'a mut RawConnection);

impl<'de> DeserializeSeed<'de> for RawConnectionIntoSeed<'_> {
    type Value = ();
    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<(), D::Error> {
        struct V<'a>(&'a mut RawConnection);
        impl<'de> Visitor<'de> for V<'_> {
            type Value = ();
            fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
                f.write_str("connection object")
            }
            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<(), A::Error> {
                enum Field {
                    Id,
                    Metadata,
                    Upload,
                    Download,
                    Start,
                    Chains,
                    Ignore,
                }
                impl<'de> Deserialize<'de> for Field {
                    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
                        struct F;
                        impl<'de> Visitor<'de> for F {
                            type Value = Field;
                            fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
                                f.write_str("connection field name")
                            }
                            fn visit_str<E: de::Error>(self, v: &str) -> Result<Field, E> {
                                Ok(match v {
                                    "id" => Field::Id,
                                    "metadata" => Field::Metadata,
                                    "upload" => Field::Upload,
                                    "download" => Field::Download,
                                    "start" => Field::Start,
                                    "chains" => Field::Chains,
                                    _ => Field::Ignore,
                                })
                            }
                        }
                        d.deserialize_identifier(F)
                    }
                }
                while let Some(field) = map.next_key::<Field>()? {
                    match field {
                        Field::Id => map.next_value_seed(StrIntoSeed(&mut self.0.id))?,
                        Field::Metadata => {
                            map.next_value_seed(MetadataIntoSeed(&mut self.0.metadata))?
                        }
                        Field::Upload => self.0.upload = map.next_value()?,
                        Field::Download => self.0.download = map.next_value()?,
                        Field::Start => map.next_value_seed(StrIntoSeed(&mut self.0.start))?,
                        Field::Chains => map.next_value_seed(ChainsIntoSeed {
                            chains: &mut self.0.chains,
                            pool: &mut self.0.chains_pool,
                        })?,
                        Field::Ignore => {
                            let _: de::IgnoredAny = map.next_value()?;
                        }
                    }
                }
                Ok(())
            }
        }
        self.0.reset();
        deserializer.deserialize_map(V(self.0))
    }
}

fn deserialize_port<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Option<u16>, D::Error> {
    struct PortVisitor;
    impl<'de> Visitor<'de> for PortVisitor {
        type Value = Option<u16>;
        fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
            f.write_str("port number or numeric string")
        }
        fn visit_u64<E: de::Error>(self, v: u64) -> Result<Option<u16>, E> {
            Ok(u16::try_from(v).ok().filter(|n| *n > 0))
        }
        fn visit_i64<E: de::Error>(self, v: i64) -> Result<Option<u16>, E> {
            Ok(u16::try_from(v).ok().filter(|n| *n > 0))
        }
        fn visit_str<E: de::Error>(self, v: &str) -> Result<Option<u16>, E> {
            Ok(v.trim().parse::<u16>().ok().filter(|n| *n > 0))
        }
        fn visit_unit<E: de::Error>(self) -> Result<Option<u16>, E> {
            Ok(None)
        }
        fn visit_none<E: de::Error>(self) -> Result<Option<u16>, E> {
            Ok(None)
        }
    }
    deserializer.deserialize_any(PortVisitor)
}

struct HeapConn {
    bytes: u64,
    seq: usize,
    raw: RawConnection,
}

impl PartialEq for HeapConn {
    fn eq(&self, other: &Self) -> bool {
        self.bytes == other.bytes && self.seq == other.seq
    }
}
impl Eq for HeapConn {}
impl PartialOrd for HeapConn {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}
impl Ord for HeapConn {
    fn cmp(&self, other: &Self) -> Ordering {
        self.bytes.cmp(&other.bytes).then_with(|| other.seq.cmp(&self.seq))
    }
}

fn deserialize_top_connections<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<TopConnections, D::Error> {
    struct TopVisitor;
    impl<'de> Visitor<'de> for TopVisitor {
        type Value = TopConnections;
        fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
            f.write_str("connection array")
        }
        fn visit_unit<E: de::Error>(self) -> Result<TopConnections, E> {
            Ok(TopConnections::default())
        }
        fn visit_none<E: de::Error>(self) -> Result<TopConnections, E> {
            Ok(TopConnections::default())
        }
        fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<TopConnections, A::Error> {
            let mut total = 0usize;
            let mut heap: BinaryHeap<Reverse<HeapConn>> =
                BinaryHeap::with_capacity(UI_CONNECTION_CAP + 1);
            let mut scratch = RawConnection::default();
            while seq
                .next_element_seed(RawConnectionIntoSeed(&mut scratch))?
                .is_some()
            {
                let idx = total;
                total += 1;
                let bytes = scratch.total_bytes();
                if heap.len() < UI_CONNECTION_CAP {
                    let raw = std::mem::take(&mut scratch);
                    heap.push(Reverse(HeapConn { bytes, seq: idx, raw }));
                } else if let Some(mut min_entry) = heap.peek_mut() {
                    if bytes > min_entry.0.bytes {
                        min_entry.0.bytes = bytes;
                        min_entry.0.seq = idx;
                        std::mem::swap(&mut min_entry.0.raw, &mut scratch);
                    }
                }
            }
            let mut top: Vec<RawConnection> = heap.into_iter().map(|r| r.0.raw).collect();
            top.sort_unstable_by(|a, b| b.total_bytes().cmp(&a.total_bytes()));
            Ok(TopConnections { total, top })
        }
    }
    deserializer.deserialize_any(TopVisitor)
}

#[derive(Deserialize, Default)]
struct ProxiesResponse {
    #[serde(default)]
    proxies: HashMap<String, RawProxy>,
}

#[derive(Deserialize, Default)]
struct RawProxy {
    #[serde(default, rename = "type")]
    kind: String,
    #[serde(default)]
    now: String,
    #[serde(default)]
    all: Vec<String>,
    #[serde(default)]
    history: Vec<RawHistory>,
}

#[derive(Deserialize, Default)]
struct RawHistory {
    #[serde(default)]
    delay: u32,
}

fn controller_agent() -> &'static ureq::Agent {
    static AGENT: std::sync::OnceLock<ureq::Agent> = std::sync::OnceLock::new();
    AGENT.get_or_init(|| {
        ureq::AgentBuilder::new()
            .timeout_connect(Duration::from_millis(500))
            .max_idle_connections_per_host(4)
            .build()
    })
}

fn auth_header() -> &'static str {
    static HEADER: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    HEADER.get_or_init(|| format!("Bearer {CONTROLLER_SECRET}"))
}

pub fn fetch(mixed_port: u16, system_extension: bool) -> Result<TrafficSnapshot> {
    fetch_with_activity(
        mixed_port,
        system_extension,
        crate::network_extension::lookup_activity_processes,
    )
}

pub fn fetch_with_activity(
    mixed_port: u16,
    system_extension: bool,
    lookup_activity: impl FnOnce(bool, &[u16]) -> HashMap<u16, crate::network_extension::ActivityProcess>,
) -> Result<TrafficSnapshot> {
    let url = format!(
        "http://127.0.0.1:{}/connections",
        controller_port(mixed_port)
    );
    let resp = controller_agent()
        .get(&url)
        .timeout(FETCH_TIMEOUT)
        .set("Authorization", auth_header())
        .call()
        .with_context(|| format!("GET connections :{}", controller_port(mixed_port)))?;
    let parsed: ConnectionsResponse = serde_json::from_reader(
        std::io::BufReader::with_capacity(64 * 1024, resp.into_reader()),
    )
    .context("parse connections json")?;
    let connection_count = parsed.connections.total;
    record_connection_count(connection_count);
    let source_ports: Vec<u16> = if system_extension {
        parsed
            .connections
            .top
            .iter()
            .filter_map(|raw| raw.metadata.source_port)
            .collect()
    } else {
        Vec::new()
    };
    let by_port = lookup_activity(system_extension, &source_ports);
    let now_unix = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .map(|d| d.as_secs() as i64);
    let connections: Vec<LiveConnection> = parsed
        .connections
        .top
        .into_iter()
        .map(|raw| LiveConnection::from_raw_at(raw, &by_port, now_unix))
        .collect();
    Ok(TrafficSnapshot {
        connections,
        connection_count,
        upload_total: parsed.upload_total,
        download_total: parsed.download_total,
    })
}

pub fn fetch_totals(mixed_port: u16) -> Result<TrafficTotals> {
    let url = format!(
        "http://127.0.0.1:{}/connections",
        controller_port(mixed_port)
    );
    let resp = controller_agent()
        .get(&url)
        .timeout(FETCH_TIMEOUT)
        .set("Authorization", auth_header())
        .call()
        .with_context(|| format!("GET connections totals :{}", controller_port(mixed_port)))?;
    let parsed: TotalsResponse = serde_json::from_reader(
        std::io::BufReader::with_capacity(64 * 1024, resp.into_reader()),
    )
    .context("parse connections totals json")?;
    record_connection_count(parsed.connections);
    Ok(TrafficTotals {
        upload_total: parsed.upload_total,
        download_total: parsed.download_total,
        connection_count: parsed.connections,
    })
}

pub fn close_one(mixed_port: u16, id: &str) -> Result<()> {
    if id.is_empty() {
        bail!("connection id is empty");
    }
    let url = format!(
        "http://127.0.0.1:{}/connections/{}",
        controller_port(mixed_port),
        encode_path_segment(id)
    );
    controller_agent()
        .delete(&url)
        .timeout(FETCH_TIMEOUT)
        .set("Authorization", auth_header())
        .call()
        .with_context(|| format!("DELETE connection :{}", controller_port(mixed_port)))?;
    Ok(())
}

pub fn close_all(mixed_port: u16) -> Result<()> {
    let url = format!(
        "http://127.0.0.1:{}/connections",
        controller_port(mixed_port)
    );
    controller_agent()
        .delete(&url)
        .timeout(FETCH_TIMEOUT)
        .set("Authorization", auth_header())
        .call()
        .with_context(|| format!("DELETE connections :{}", controller_port(mixed_port)))?;
    Ok(())
}

fn fetch_single_proxy(mixed_port: u16, group_name: &str) -> Result<RawProxy> {
    fetch_single_proxy_at(controller_port(mixed_port), group_name)
}

fn fetch_single_proxy_at(port: u16, group_name: &str) -> Result<RawProxy> {
    let url = format!(
        "http://127.0.0.1:{port}/proxies/{}",
        encode_path_segment(group_name)
    );
    let primary_err = match controller_agent()
        .get(&url)
        .timeout(FETCH_TIMEOUT)
        .set("Authorization", auth_header())
        .call()
    {
        Ok(resp) => match resp.into_string() {
            Ok(body) => return serde_json::from_str(&body).context("parse single proxy json"),
            Err(err) => anyhow::Error::new(err).context("read controller body"),
        },
        Err(ureq::Error::Status(404, _)) => bail!("proxy group missing: {group_name}"),
        Err(err @ ureq::Error::Status(_, _)) => {
            return Err(err).with_context(|| format!("GET {url}"));
        }
        Err(err @ ureq::Error::Transport(_)) => {
            anyhow::Error::new(err).context(format!("GET {url}"))
        }
    };
    // Mihomo's single-proxy endpoint can drop keep-alive sockets with EOF;
    // fall back to the full /proxies map before failing the caller.
    match fetch_proxies_map_at(port) {
        Ok(mut map) => {
            let count = SINGLE_PROXY_FALLBACKS.fetch_add(1, AtomicOrdering::Relaxed) + 1;
            log::warn(
                "controller",
                format!(
                    "single proxy GET /proxies/{group_name} fell back to /proxies (count={count}): {primary_err:#}"
                ),
            );
            map.remove(group_name)
                .ok_or_else(|| anyhow::anyhow!("proxy group missing: {group_name}"))
        }
        Err(_) => Err(primary_err),
    }
}

pub fn probe(mixed_port: u16, group_name: &str) -> Result<String> {
    if group_name == "DIRECT" || group_name == "REJECT" {
        ready(mixed_port)?;
        return Ok(group_name.into());
    }
    let raw = fetch_single_proxy(mixed_port, group_name)?;
    if !is_group_kind(&raw.kind) {
        bail!("proxy group missing: {group_name}");
    }
    if !raw.now.trim().is_empty() {
        Ok(raw.now)
    } else {
        bail!("group {group_name} has no now")
    }
}

/// Probe the currently selected member through Mihomo's delay endpoint. This
/// is intentionally separate from `probe`, which only verifies that the
/// controller returned a non-empty group selection.
pub fn probe_proxy_delay(mixed_port: u16, proxy_name: &str) -> Result<u32> {
    if proxy_name.trim().is_empty() || proxy_name == "REJECT" {
        bail!("proxy member is unavailable");
    }
    let encoded = encode_path_segment(proxy_name);
    let target = encode_path_segment("https://www.gstatic.com/generate_204");
    let url = format!(
        "http://127.0.0.1:{}/proxies/{encoded}/delay?url={target}&timeout=3000",
        controller_port(mixed_port)
    );
    let body = authorized_get(&url, PROBE_TIMEOUT)
        .with_context(|| format!("probe proxy member {proxy_name}"))?;
    let delays = parse_delay_map(&body).context("parse proxy delay response")?;
    delays
        .values()
        .next()
        .copied()
        .context("proxy delay response did not include a delay")
}

pub fn ready(mixed_port: u16) -> Result<()> {
    let url = format!("http://127.0.0.1:{}/version", controller_port(mixed_port));
    let body = authorized_get(&url, FETCH_TIMEOUT).context("Mihomo controller unavailable")?;
    let version: Value =
        serde_json::from_str(&body).context("invalid Mihomo controller response")?;
    if version.get("version").and_then(Value::as_str).is_none() {
        bail!("Mihomo controller did not report its version");
    }
    Ok(())
}

fn fetch_proxies_map_at(port: u16) -> Result<HashMap<String, RawProxy>> {
    let url = format!("http://127.0.0.1:{port}/proxies");
    let body =
        authorized_get(&url, FETCH_TIMEOUT).with_context(|| format!("GET proxies :{port}"))?;
    let parsed: ProxiesResponse = serde_json::from_str(&body).context("parse proxies json")?;
    Ok(parsed.proxies)
}

fn fetch_proxies_at(port: u16) -> Result<Vec<LiveGroup>> {
    let proxies = fetch_proxies_map_at(port)?;
    let mut groups: Vec<LiveGroup> = proxies
        .iter()
        .filter_map(|(name, raw)| LiveGroup::from_raw(name, raw, &proxies))
        .collect();
    groups.sort_by(|a, b| a.name.cmp(&b.name));
    record_group_selection_changes(&groups);
    Ok(groups)
}

pub fn fetch_proxies(mixed_port: u16) -> Result<Vec<LiveGroup>> {
    fetch_proxies_at(controller_port(mixed_port))
}

fn record_group_selection_changes(groups: &[LiveGroup]) {
    let mut previous = LAST_GROUP_SELECTIONS
        .lock()
        .unwrap_or_else(|err| err.into_inner());
    let live_names: HashSet<&str> = groups.iter().map(|g| g.name.as_str()).collect();
    previous.retain(|name, _| live_names.contains(name.as_str()));
    for group in groups {
        let now = group.now.trim();
        if now.is_empty() {
            continue;
        }
        if let Some(before) = previous.get(&group.name) {
            if before != now {
                log::info(
                    "proxy-group",
                    format!(
                        "group={} kind={} changed {} -> {}",
                        group.name, group.kind, before, now
                    ),
                );
                previous.insert(group.name.clone(), now.to_string());
            }
        } else {
            previous.insert(group.name.clone(), now.to_string());
        }
    }
}

pub fn fetch_live(mixed_port: u16, need: LiveNeed, system_extension: bool) -> Result<LiveSnapshot> {
    fetch_live_with_activity(
        mixed_port,
        need,
        system_extension,
        crate::network_extension::lookup_activity_processes,
    )
}

pub fn fetch_live_with_activity(
    mixed_port: u16,
    need: LiveNeed,
    system_extension: bool,
    lookup_activity: impl FnOnce(
        bool,
        &[u16],
    ) -> HashMap<u16, crate::network_extension::ActivityProcess>,
) -> Result<LiveSnapshot> {
    let (traffic, fetched_rows, traffic_error) = match need {
        LiveNeed::Rows => match fetch_with_activity(mixed_port, system_extension, lookup_activity) {
            Ok(traffic) => (traffic, true, None),
            Err(error) => (TrafficSnapshot::default(), false, Some(error.to_string())),
        },
        LiveNeed::Totals => {
            let totals = fetch_totals(mixed_port)?;
            (
                TrafficSnapshot {
                    connections: Vec::new(),
                    connection_count: totals.connection_count,
                    upload_total: totals.upload_total,
                    download_total: totals.download_total,
                },
                false,
                None,
            )
        }
    };
    let groups = fetch_proxies(mixed_port)?;
    Ok(LiveSnapshot {
        traffic,
        groups,
        fetched_rows,
        traffic_error,
    })
}

fn put_proxy_selection_at(port: u16, group: &str, name: &str) -> Result<()> {
    let url = format!(
        "http://127.0.0.1:{port}/proxies/{}",
        encode_path_segment(group)
    );
    let body = serde_json::json!({ "name": name }).to_string();
    controller_agent()
        .put(&url)
        .timeout(FETCH_TIMEOUT)
        .set("Authorization", auth_header())
        .set("Content-Type", "application/json")
        .send_string(&body)
        .with_context(|| format!("PUT proxy {group} :{port}"))?;
    Ok(())
}

fn select_proxy_at(port: u16, group: &str, name: &str) -> Result<()> {
    if group.is_empty() || name.is_empty() {
        bail!("proxy group and member are required");
    }
    let live = fetch_single_proxy_at(port, group)?;
    if !is_group_kind(&live.kind) {
        bail!("proxy group missing: {group}");
    }
    if !live.kind.eq_ignore_ascii_case("selector") {
        bail!("proxy group {group} is automatic and cannot be selected manually");
    }
    if group != GLOBAL_GROUP && name == "REJECT" {
        bail!("proxy group {group} has no usable nodes");
    }
    if !live.all.iter().any(|member| member == name) {
        bail!("proxy member {name} is not in group {group}");
    }
    put_proxy_selection_at(port, group, name)?;
    let updated = fetch_single_proxy_at(port, group)
        .with_context(|| format!("verify proxy selection for {group}"))?;
    if updated.now != name {
        bail!(
            "proxy selection was not applied: {group} remains {}",
            updated.now
        );
    }
    log::info("controller", format!("select {group} -> {name}"));
    Ok(())
}

pub fn select_proxy(mixed_port: u16, group: &str, name: &str) -> Result<()> {
    select_proxy_at(controller_port(mixed_port), group, name)
}

/// Clear Mihomo's persisted manual pin for an automatic group. Mihomo stores
/// SelectAble state for fallback/url-test groups in its profile cache; after a
/// config reload that stale pin can keep a dead member selected indefinitely.
pub fn clear_auto_selection(mixed_port: u16, group: &str) -> Result<()> {
    if group.is_empty() {
        bail!("proxy group is required");
    }
    let url = format!(
        "http://127.0.0.1:{}/proxies/{}",
        controller_port(mixed_port),
        encode_path_segment(group)
    );
    controller_agent()
        .delete(&url)
        .timeout(FETCH_TIMEOUT)
        .set("Authorization", auth_header())
        .call()
        .with_context(|| format!("clear automatic proxy selection {group}"))?;
    Ok(())
}

pub fn test_group_delay(mixed_port: u16, group: &str) -> Result<HashMap<String, u32>> {
    let port = controller_port(mixed_port);
    let encoded = encode_path_segment(group);
    let probe = encode_path_segment("https://www.gstatic.com/generate_204");
    let url = format!("http://127.0.0.1:{port}/group/{encoded}/delay?url={probe}&timeout=5000");
    match authorized_get(&url, Duration::from_secs(8)) {
        Ok(body) => parse_delay_map(&body),
        Err(_) => {
            let url =
                format!("http://127.0.0.1:{port}/proxies/{encoded}/delay?url={probe}&timeout=5000");
            let body = authorized_get(&url, Duration::from_secs(8))
                .with_context(|| format!("GET delay {group} :{port}"))?;
            parse_delay_map(&body)
        }
    }
}

pub fn selection_restores(strategy: &Strategy) -> Vec<(&str, &str)> {
    let mut out: Vec<(&str, &str)> = strategy
        .groups
        .iter()
        .filter(|group| group.kind == "select")
        .filter_map(|group| {
            let pick = group.selected.trim();
            (!pick.is_empty()).then_some((group.name.as_str(), pick))
        })
        .collect();
    let global = strategy.global_selected.trim();
    if !global.is_empty() {
        out.push((GLOBAL_GROUP, global));
    }
    out
}

pub fn restore_selections(mixed_port: u16, strategy: &Strategy) -> Result<Vec<String>> {
    let (notes, _) = restore_selections_with_groups(mixed_port, strategy)?;
    Ok(notes)
}

pub(crate) fn restore_selections_with_groups(
    mixed_port: u16,
    strategy: &Strategy,
) -> Result<(Vec<String>, Vec<LiveGroup>)> {
    restore_selections_with_groups_at(controller_port(mixed_port), strategy)
}

fn restore_selections_with_groups_at(
    port: u16,
    strategy: &Strategy,
) -> Result<(Vec<String>, Vec<LiveGroup>)> {
    let mut restores = selection_restores(strategy);
    let global_default = strategy.default_group_name();
    if strategy.global_selected.trim().is_empty()
        && (strategy.mixed_mode == crate::strategy::InboundMode::Global
            || (strategy.system_extension
                && strategy.extension_mode == crate::strategy::InboundMode::Global))
    {
        restores.push((GLOBAL_GROUP, global_default));
    }
    let groups = fetch_proxies_at(port)?;
    let mut notes = Vec::new();
    let mut changed = Vec::new();
    for (group, pick) in restores {
        let live = groups
            .iter()
            .find(|live| live.name == group)
            .with_context(|| format!("cannot restore missing proxy group: {group}"))?;
        let valid = live.members.iter().any(|member| member.name == pick);
        let replacement = if valid {
            Some(pick)
        } else if group == GLOBAL_GROUP {
            live.members
                .iter()
                .find(|member| member.name == global_default && member.name != "DIRECT")
                .map(|member| member.name.as_str())
        } else {
            live.members
                .iter()
                .find(|member| member.name != "DIRECT" && member.name != "REJECT")
                .map(|member| member.name.as_str())
        };
        let Some(replacement) = replacement else {
            if group != GLOBAL_GROUP && live.now == "REJECT" {
                notes.push(format!("节点组 {group} 为空，历史选择无法恢复"));
                continue;
            }
            bail!(
                "cannot restore {group}: requested member is missing and no valid default exists"
            );
        };
        if !valid {
            notes.push(format!("{group} 的历史选择已失效，已选择 {replacement}"));
        }
        if !live.kind.eq_ignore_ascii_case("selector") {
            bail!("proxy group {group} is automatic and cannot be selected manually");
        }
        if group != GLOBAL_GROUP && replacement == "REJECT" {
            bail!("proxy group {group} has no usable nodes");
        }
        if live.now == replacement {
            continue;
        }
        put_proxy_selection_at(port, group, replacement)
            .with_context(|| format!("restore proxy selection for {group}"))?;
        changed.push((group, replacement.to_string()));
    }
    if changed.is_empty() {
        return Ok((notes, groups));
    }
    let updated = fetch_proxies_at(port)?;
    for (group, replacement) in changed {
        let live = updated
            .iter()
            .find(|live| live.name == group)
            .with_context(|| format!("verify proxy selection for {group}: group missing"))?;
        if live.now != replacement {
            bail!(
                "proxy selection was not applied: {group} remains {}",
                live.now
            );
        }
        log::info("controller", format!("select {group} -> {replacement}"));
    }
    Ok((notes, updated))
}

pub fn reload(mixed_port: u16) -> Result<()> {
    let path = paths::runtime_yaml_path()?;
    let url = format!(
        "http://127.0.0.1:{}/configs?force=true",
        controller_port(mixed_port)
    );
    let body = serde_json::json!({ "path": path.to_string_lossy() }).to_string();
    controller_agent()
        .put(&url)
        .timeout(Duration::from_secs(5))
        .set("Authorization", auth_header())
        .set("Content-Type", "application/json")
        .send_string(&body)
        .with_context(|| format!("PUT configs :{}", controller_port(mixed_port)))?;
    log::info("controller", "reloaded runtime.yaml");
    Ok(())
}

impl LiveGroup {
    fn from_raw(name: &str, raw: &RawProxy, all: &HashMap<String, RawProxy>) -> Option<Self> {
        if !is_group_kind(&raw.kind) {
            return None;
        }
        let members = raw
            .all
            .iter()
            .filter(|member| name == GLOBAL_GROUP || member.as_str() != "REJECT")
            .map(|member| LiveMember {
                name: member.clone(),
                delay: all.get(member).and_then(latest_delay),
            })
            .collect();
        Some(Self {
            name: name.to_string(),
            kind: normalize_group_kind(&raw.kind),
            now: raw.now.clone(),
            members,
        })
    }
}

fn is_group_kind(kind: &str) -> bool {
    kind.eq_ignore_ascii_case("selector")
        || kind.eq_ignore_ascii_case("urltest")
        || kind.eq_ignore_ascii_case("fallback")
        || kind.eq_ignore_ascii_case("loadbalance")
        || kind.eq_ignore_ascii_case("relay")
}

fn normalize_group_kind(kind: &str) -> String {
    if kind.eq_ignore_ascii_case("urltest") {
        "url-test".into()
    } else if kind.eq_ignore_ascii_case("fallback") {
        "fallback".into()
    } else if kind.eq_ignore_ascii_case("selector") {
        "selector".into()
    } else {
        kind.to_ascii_lowercase()
    }
}

fn latest_delay(raw: &RawProxy) -> Option<u32> {
    raw.history.last().map(|item| item.delay)
}

fn count_seq<'de, D: Deserializer<'de>>(deserializer: D) -> Result<usize, D::Error> {
    struct CountVisitor;
    impl<'de> Visitor<'de> for CountVisitor {
        type Value = usize;
        fn expecting(&self, formatter: &mut std::fmt::Formatter) -> std::fmt::Result {
            formatter.write_str("connection array")
        }
        fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<usize, A::Error> {
            let mut n = 0usize;
            while seq.next_element::<de::IgnoredAny>()?.is_some() {
                n += 1;
            }
            Ok(n)
        }
    }
    deserializer.deserialize_seq(CountVisitor)
}

fn authorized_get(url: &str, timeout: Duration) -> Result<String> {
    controller_agent()
        .get(url)
        .timeout(timeout)
        .set("Authorization", auth_header())
        .call()
        .with_context(|| format!("GET {url}"))?
        .into_string()
        .context("read controller body")
}

fn parse_delay_map(body: &str) -> Result<HashMap<String, u32>> {
    let value: Value = serde_json::from_str(body).context("parse delay json")?;
    match value {
        Value::Object(map) => {
            if let Some(delay) = map.get("delay").and_then(Value::as_u64) {
                let mut out = HashMap::new();
                out.insert(String::new(), delay as u32);
                return Ok(out);
            }
            Ok(map
                .into_iter()
                .filter_map(|(name, delay)| delay.as_u64().map(|n| (name, n as u32)))
                .collect())
        }
        _ => anyhow::bail!("unexpected delay json"),
    }
}

fn encode_path_segment(value: &str) -> String {
    let mut out = String::new();
    for byte in value.bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(byte as char);
            }
            _ => out.push_str(&format!("%{byte:02X}")),
        }
    }
    out
}

impl LiveConnection {
    #[cfg(test)]
    fn from_raw(
        raw: RawConnection,
        by_port: &HashMap<u16, crate::network_extension::ActivityProcess>,
    ) -> Self {
        Self::from_raw_at(raw, by_port, None)
    }

    fn from_raw_at(
        raw: RawConnection,
        by_port: &HashMap<u16, crate::network_extension::ActivityProcess>,
        now_unix: Option<i64>,
    ) -> Self {
        let mut process = process_label(&raw.metadata.process, &raw.metadata.process_path);
        let mut app_matcher = process.clone();
        if let Some(port) = raw.metadata.source_port {
            if let Some(hit) = by_port.get(&port) {
                if !hit.display.is_empty() && hit.display != "—" {
                    process = hit.display.clone();
                    app_matcher = if hit.matcher.trim().is_empty() {
                        process.clone()
                    } else {
                        hit.matcher.clone()
                    };
                }
            }
        }
        let destination = destination_label(
            &raw.metadata.host,
            &raw.metadata.destination_ip,
            raw.metadata.destination_port,
        );
        let chain = if raw.chains.is_empty() {
            "—".into()
        } else {
            raw.chains
                .iter()
                .rev()
                .map(String::as_str)
                .collect::<Vec<_>>()
                .join(" → ")
        };
        Self {
            id: raw.id,
            process,
            app_matcher,
            destination,
            destination_host: raw.metadata.host.trim().to_string(),
            destination_ip: raw.metadata.destination_ip.trim().to_string(),
            network: raw.metadata.network.to_display(),
            chain,
            upload: raw.upload,
            download: raw.download,
            duration: format_age(secs_since_start_at(&raw.start, now_unix)),
        }
    }
}

fn process_label(process: &str, path: &str) -> String {
    let name = process.trim();
    if !name.is_empty() {
        return name.to_string();
    }
    Path::new(path)
        .file_name()
        .and_then(|name| name.to_str())
        .map(str::to_string)
        .filter(|name| !name.is_empty())
        .unwrap_or_else(|| "—".into())
}

fn destination_label(host: &str, ip: &str, port: Option<u16>) -> String {
    let host = host.trim();
    let ip = ip.trim();
    let base = if !host.is_empty() {
        host
    } else if !ip.is_empty() {
        ip
    } else {
        return "—".into();
    };
    match port {
        Some(p) if p > 0 => format!("{base}:{p}"),
        _ => base.to_string(),
    }
}

pub fn format_bytes(n: u64) -> String {
    const KB: f64 = 1024.0;
    const MB: f64 = KB * 1024.0;
    const GB: f64 = MB * 1024.0;
    let n = n as f64;
    if n >= GB {
        format!("{:.1} GB", n / GB)
    } else if n >= MB {
        format!("{:.1} MB", n / MB)
    } else if n >= KB {
        format!("{:.1} KB", n / KB)
    } else {
        format!("{n:.0} B")
    }
}

pub fn format_rate(bps: u64) -> String {
    format!("{}/s", format_bytes(bps))
}

fn format_age(secs: Option<u64>) -> String {
    let Some(secs) = secs else {
        return "—".into();
    };
    if secs < 60 {
        format!("{secs}秒")
    } else if secs < 3600 {
        format!("{}分{:02}秒", secs / 60, secs % 60)
    } else {
        format!("{}小时{:02}分", secs / 3600, (secs % 3600) / 60)
    }
}

fn secs_since_start_at(start: &str, now_unix: Option<i64>) -> Option<u64> {
    let s = start.trim();
    if s.len() < 19 {
        return None;
    }
    let year: i32 = s.get(0..4)?.parse().ok()?;
    let month: u32 = s.get(5..7)?.parse().ok()?;
    let day: u32 = s.get(8..10)?.parse().ok()?;
    let hour: u32 = s.get(11..13)?.parse().ok()?;
    let min: u32 = s.get(14..16)?.parse().ok()?;
    let sec: u32 = s.get(17..19)?.parse().ok()?;
    let unix = unix_from_civil(year, month, day, hour, min, sec)?;
    let offset = timezone_offset(s.get(19..).unwrap_or(""));
    let now = match now_unix {
        Some(n) => n,
        None => SystemTime::now().duration_since(UNIX_EPOCH).ok()?.as_secs() as i64,
    };
    Some(now.saturating_sub(unix - offset).max(0) as u64)
}

fn timezone_offset(rest: &str) -> i64 {
    let Some(idx) = rest.find(['Z', 'z', '+', '-']) else {
        return 0;
    };
    let tz = &rest[idx..];
    if tz.starts_with('Z') || tz.starts_with('z') {
        return 0;
    }
    let sign: i64 = if tz.starts_with('+') { 1 } else { -1 };
    let body = tz.get(1..).unwrap_or("");
    let (hours, minutes) = if body.len() >= 5 && body.as_bytes().get(2) == Some(&b':') {
        (
            body.get(0..2).and_then(|s| s.parse().ok()).unwrap_or(0),
            body.get(3..5).and_then(|s| s.parse().ok()).unwrap_or(0),
        )
    } else if body.len() >= 4 {
        (
            body.get(0..2).and_then(|s| s.parse().ok()).unwrap_or(0),
            body.get(2..4).and_then(|s| s.parse().ok()).unwrap_or(0),
        )
    } else {
        (0, 0)
    };
    sign * (hours * 3600 + minutes * 60)
}

fn unix_from_civil(y: i32, m: u32, d: u32, hh: u32, mm: u32, ss: u32) -> Option<i64> {
    if !(1..=12).contains(&m) || !(1..=31).contains(&d) || hh > 23 || mm > 59 || ss > 60 {
        return None;
    }
    let mut y = y as i64;
    let m = m as i64;
    let d = d as i64;
    if m <= 2 {
        y -= 1;
    }
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let mp = if m > 2 { m - 3 } else { m + 9 };
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146097 + doe - 719468;
    Some(days * 86400 + i64::from(hh) * 3600 + i64::from(mm) * 60 + i64::from(ss))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::strategy::{Strategy, GLOBAL_GROUP};

    fn conn(process: &str, destination: &str, network: &str, chain: &str) -> LiveConnection {
        LiveConnection {
            id: process.to_string(),
            process: process.into(),
            app_matcher: process.into(),
            destination: destination.into(),
            destination_host: destination.into(),
            destination_ip: String::new(),
            network: network.into(),
            chain: chain.into(),
            upload: 0,
            download: 0,
            duration: "1秒".into(),
        }
    }

    #[test]
    fn chain_has_direct_reads_hops() {
        assert!(chain_has_direct("DIRECT"));
        assert!(chain_has_direct("direct"));
        assert!(chain_has_direct("PROXY → DIRECT"));
        assert!(!chain_has_direct("PROXY → HK"));
        assert!(!chain_has_direct("—"));
    }

    #[test]
    fn domestic_candidates_group_proxy_bytes_and_ignore_direct() {
        let mut bilibili = conn("Safari", "live.bilibili.com", "TCP", "PROXY");
        bilibili.upload = 10;
        bilibili.download = 90;
        let mut direct = conn("Safari", "www.baidu.com", "TCP", "DIRECT");
        direct.download = 10_000;
        let candidates = domestic_candidates(&[bilibili.clone(), bilibili]);
        assert_eq!(candidates.len(), 1);
        assert_eq!(candidates[0].key, "live.bilibili.com");
        assert_eq!(candidates[0].bytes, 200);
        assert!(domestic_candidates(&[direct]).is_empty());
    }

    #[test]
    fn unresolved_ip_candidates_are_not_called_domestic() {
        let mut row = conn("Player", "203.0.113.8:443", "TCP", "PROXY");
        row.destination_host.clear();
        row.destination_ip = "203.0.113.8".into();
        row.download = 42;
        let candidates = unresolved_ip_candidates(&[row]);
        assert_eq!(candidates[0].reason, "裸 IP，需 GeoIP 证据");
        assert!(domestic_candidates(&[]).is_empty());
    }

    #[test]
    fn country_code_suffix_is_not_enough_evidence() {
        let row = conn("Browser", "example.cn", "TCP", "PROXY");
        assert!(domestic_candidates(&[row]).is_empty());
    }

    #[test]
    fn hide_direct_drops_direct_rows() {
        let rows = [
            conn("Arc", "example.com:443", "TCP", "PROXY → HK"),
            conn("Safari", "apple.com:443", "TCP", "DIRECT"),
        ];
        let hidden = filter_connections(&rows, &ConnectionFilters::default());
        assert_eq!(hidden.len(), 1);
        assert_eq!(hidden[0].process, "Arc");

        let mut shown = ConnectionFilters::default();
        shown.show_direct = true;
        assert_eq!(filter_connections(&rows, &shown).len(), 2);
    }

    #[test]
    fn column_filters_and_together() {
        let rows = [
            conn("Arc", "github.com:443", "TCP", "PROXY → HK"),
            conn("Arc", "example.com:443", "UDP", "PROXY → JP"),
            conn("Safari", "github.com:443", "TCP", "PROXY → HK"),
        ];
        let mut filters = ConnectionFilters {
            show_direct: true,
            process: Some("Arc".into()),
            destination: Some("github.com:443".into()),
            ..ConnectionFilters::default()
        };
        let shown = filter_connections(&rows, &filters);
        assert_eq!(shown.len(), 1);
        assert_eq!(shown[0].network, "TCP");

        filters.set_column(ConnectionColumn::Process, None);
        assert_eq!(filter_connections(&rows, &filters).len(), 2);
    }

    #[test]
    fn restore_includes_global_and_select_groups() {
        let mut strategy = Strategy::default();
        strategy.groups[0].selected = "HK".into();
        strategy.global_selected = "DIRECT".into();
        assert_eq!(
            selection_restores(&strategy),
            [("PROXY", "HK"), (GLOBAL_GROUP, "DIRECT")]
        );
        strategy.global_selected.clear();
        assert_eq!(selection_restores(&strategy), [("PROXY", "HK")]);
    }

    #[test]
    fn column_values_ignore_own_filter() {
        let rows = [
            conn("Arc", "github.com:443", "TCP", "PROXY → HK"),
            conn("Safari", "apple.com:443", "TCP", "PROXY → HK"),
        ];
        let filters = ConnectionFilters {
            show_direct: true,
            process: Some("Arc".into()),
            ..ConnectionFilters::default()
        };
        assert_eq!(
            connection_column_values(&rows, &filters, ConnectionColumn::Process),
            ["Arc", "Safari"]
        );
        assert_eq!(
            connection_column_values(&rows, &filters, ConnectionColumn::Destination),
            ["github.com:443"]
        );
    }

    fn raw_conn(id: &str, source_port: u16, process: &str, host: &str) -> RawConnection {
        RawConnection {
            id: id.into(),
            metadata: RawMetadata {
                source_port: (source_port > 0).then_some(source_port),
                process: process.into(),
                host: host.into(),
                destination_port: Some(443),
                network: RawNetwork::Tcp,
                ..RawMetadata::default()
            },
            upload: 0,
            download: 0,
            start: String::new(),
            chains: vec!["PROXY".into()],
            chains_pool: Vec::new(),
        }
    }

    #[test]
    fn activity_port_join_overrides_process_without_crossing_rows() {
        let mut by_port = HashMap::new();
        by_port.insert(
            41234,
            crate::network_extension::ActivityProcess {
                display: "Safari".into(),
                matcher: "com.apple.Safari".into(),
            },
        );
        by_port.insert(
            41235,
            crate::network_extension::ActivityProcess {
                display: "Arc".into(),
                matcher: "company.thebrowser.Browser".into(),
            },
        );
        let safari = LiveConnection::from_raw(
            raw_conn("1", 41234, "myproxy-extension", "apple.com"),
            &by_port,
        );
        let arc = LiveConnection::from_raw(
            raw_conn("2", 41235, "myproxy-extension", "github.com"),
            &by_port,
        );
        let untouched = LiveConnection::from_raw(raw_conn("3", 9, "curl", "example.com"), &by_port);
        assert_eq!(safari.process, "Safari");
        assert_eq!(safari.app_matcher, "com.apple.Safari");
        assert_eq!(arc.process, "Arc");
        assert_eq!(arc.app_matcher, "company.thebrowser.Browser");
        assert_eq!(untouched.process, "curl");
        assert_eq!(untouched.app_matcher, "curl");
    }

    #[test]
    fn streaming_connections_keeps_exact_top_cap_and_mixed_port_types() {
        let mut items = String::new();
        for i in 0..350usize {
            if i > 0 {
                items.push(',');
            }
            let port_json = if i % 2 == 0 {
                format!("\"{}\"", 20_000 + i)
            } else {
                format!("{}", 20_000 + i)
            };
            items.push_str(&format!(
                r#"{{"id":"c{i}","metadata":{{"network":"tcp","host":"h{i}.test","destinationPort":443,"sourcePort":{port_json},"process":"app"}},"upload":{i},"download":{}}}"#,
                i * 10
            ));
        }
        let body = format!(r#"{{"uploadTotal":1,"downloadTotal":2,"connections":[{items}]}}"#);
        let parsed: ConnectionsResponse = serde_json::from_str(&body).unwrap();
        assert_eq!(parsed.connections.total, 350);
        assert_eq!(parsed.connections.top.len(), UI_CONNECTION_CAP);
        assert_eq!(parsed.connections.top[0].id, "c349");
        assert_eq!(parsed.connections.top[0].metadata.source_port, Some(20_349));
        assert_eq!(parsed.connections.top[1].id, "c348");
        assert_eq!(parsed.connections.top[1].metadata.source_port, Some(20_348));
        assert_eq!(parsed.connections.top[UI_CONNECTION_CAP - 1].id, "c150");
    }

    enum MockResponse {
        Json(String),
        Status(u16, &'static str, &'static str),
        Eof,
    }

    struct MockServer {
        port: u16,
        stop: std::sync::Arc<std::sync::atomic::AtomicBool>,
        requests: std::sync::Arc<Mutex<Vec<(String, String, String)>>>,
        handle: Option<std::thread::JoinHandle<()>>,
    }

    impl MockServer {
        fn spawn(handler: impl Fn(&str, &str, &str) -> MockResponse + Send + 'static) -> Self {
            use std::io::{Read, Write};
            use std::net::TcpListener;
            use std::sync::atomic::{AtomicBool, Ordering};
            use std::sync::Arc;

            let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock listener");
            listener.set_nonblocking(true).expect("set nonblocking");
            let port = listener.local_addr().expect("local addr").port();
            let stop = Arc::new(AtomicBool::new(false));
            let requests = Arc::new(Mutex::new(Vec::new()));
            let stop_thread = Arc::clone(&stop);
            let requests_thread = Arc::clone(&requests);

            let handle = std::thread::spawn(move || {
                while !stop_thread.load(Ordering::Acquire) {
                    let mut stream = match listener.accept() {
                        Ok((stream, _)) => stream,
                        Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                            std::thread::sleep(Duration::from_millis(5));
                            continue;
                        }
                        Err(_) => break,
                    };
                    let _ = stream.set_read_timeout(Some(Duration::from_millis(200)));
                    let _ = stream.set_write_timeout(Some(Duration::from_millis(200)));
                    let _ = stream.set_nonblocking(false);

                    let mut buf = Vec::new();
                    let mut chunk = [0u8; 1024];
                    let header_end = loop {
                        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                            break Some(pos + 4);
                        }
                        match stream.read(&mut chunk) {
                            Ok(0) | Err(_) => break None,
                            Ok(n) => buf.extend_from_slice(&chunk[..n]),
                        }
                    };
                    let Some(header_end) = header_end else {
                        continue;
                    };
                    let header_text = String::from_utf8_lossy(&buf[..header_end]).into_owned();
                    let mut lines = header_text.lines();
                    let Some(request_line) = lines.next() else {
                        continue;
                    };
                    let mut parts = request_line.split_whitespace();
                    let method = parts.next().unwrap_or("").to_string();
                    let path = parts.next().unwrap_or("").to_string();
                    let content_length = lines
                        .find_map(|line| {
                            let (k, v) = line.split_once(':')?;
                            k.trim()
                                .eq_ignore_ascii_case("content-length")
                                .then(|| v.trim().parse::<usize>().ok())
                                .flatten()
                        })
                        .unwrap_or(0);
                    let mut body_bytes = buf[header_end..].to_vec();
                    while body_bytes.len() < content_length {
                        match stream.read(&mut chunk) {
                            Ok(0) | Err(_) => break,
                            Ok(n) => body_bytes.extend_from_slice(&chunk[..n]),
                        }
                    }
                    body_bytes.truncate(content_length);
                    let body = String::from_utf8_lossy(&body_bytes).into_owned();
                    requests_thread.lock().unwrap().push((
                        method.clone(),
                        path.clone(),
                        body.clone(),
                    ));

                    match handler(&method, &path, &body) {
                        MockResponse::Json(json) => {
                            let resp = format!(
                                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                                json.len(),
                                json
                            );
                            let _ = stream.write_all(resp.as_bytes());
                            let _ = stream.flush();
                        }
                        MockResponse::Status(code, reason, body) => {
                            let resp = format!(
                                "HTTP/1.1 {code} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                                body.len(),
                                body
                            );
                            let _ = stream.write_all(resp.as_bytes());
                            let _ = stream.flush();
                        }
                        MockResponse::Eof => {
                            drop(stream);
                        }
                    }
                }
            });

            Self {
                port,
                stop,
                requests,
                handle: Some(handle),
            }
        }

        fn recorded(&self) -> Vec<(String, String, String)> {
            self.requests.lock().unwrap().clone()
        }
    }

    impl Drop for MockServer {
        fn drop(&mut self) {
            self.stop.store(true, std::sync::atomic::Ordering::Release);
            if let Some(handle) = self.handle.take() {
                let _ = handle.join();
            }
        }
    }

    #[test]
    fn fetch_single_proxy_falls_back_to_proxies_map_on_unexpected_eof() {
        let server = MockServer::spawn(|method, path, _| match (method, path) {
            ("GET", "/proxies/PROXY") => MockResponse::Eof,
            ("GET", "/proxies") => MockResponse::Json(
                r#"{"proxies":{"PROXY":{"type":"Selector","now":"HK","all":["HK","JP"]}}}"#.into(),
            ),
            _ => MockResponse::Status(404, "Not Found", r#"{"message":"not found"}"#),
        });

        let before = single_proxy_fallback_count();
        let raw = fetch_single_proxy_at(server.port, "PROXY").expect("fallback succeeds");
        assert!(single_proxy_fallback_count() >= before + 1);
        assert_eq!(raw.kind, "Selector");
        assert_eq!(raw.now, "HK");
        assert_eq!(raw.all, vec!["HK", "JP"]);

        let reqs = server.recorded();
        assert!(reqs
            .iter()
            .any(|(m, p, _)| m == "GET" && p == "/proxies/PROXY"));
        assert!(reqs.iter().any(|(m, p, _)| m == "GET" && p == "/proxies"));
    }

    #[test]
    fn fetch_single_proxy_does_not_mask_404_with_fallback() {
        let server = MockServer::spawn(|method, path, _| match (method, path) {
            ("GET", "/proxies/MISSING") => {
                MockResponse::Status(404, "Not Found", r#"{"message":"resource not found"}"#)
            }
            ("GET", "/proxies") => MockResponse::Json(
                r#"{"proxies":{"MISSING":{"type":"Selector","now":"HK","all":["HK"]}}}"#.into(),
            ),
            _ => MockResponse::Status(500, "Internal Server Error", "{}"),
        });

        let err = fetch_single_proxy_at(server.port, "MISSING")
            .err()
            .expect("404 error");
        assert!(err.to_string().contains("proxy group missing: MISSING"));

        let reqs = server.recorded();
        assert!(reqs.iter().all(|(_, p, _)| p != "/proxies"));
        assert!(reqs
            .iter()
            .any(|(m, p, _)| m == "GET" && p == "/proxies/MISSING"));
    }

    #[test]
    fn select_proxy_reports_verify_error_not_disappeared_on_transport_eof() {
        let get_count = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let get_count_srv = std::sync::Arc::clone(&get_count);
        let server = MockServer::spawn(move |method, path, _| match (method, path) {
            ("GET", "/proxies/PROXY") => {
                if get_count_srv.fetch_add(1, std::sync::atomic::Ordering::AcqRel) == 0 {
                    MockResponse::Json(r#"{"type":"Selector","now":"HK","all":["HK","JP"]}"#.into())
                } else {
                    MockResponse::Eof
                }
            }
            ("PUT", "/proxies/PROXY") => MockResponse::Status(204, "No Content", ""),
            ("GET", "/proxies") => MockResponse::Eof,
            _ => MockResponse::Status(404, "Not Found", "{}"),
        });

        let err =
            select_proxy_at(server.port, "PROXY", "JP").expect_err("verify failure must surface");
        let message = format!("{err:#}");
        assert!(
            message.contains("verify proxy selection for PROXY"),
            "unexpected error: {message}"
        );
        assert!(
            message.contains("/proxies/PROXY"),
            "error must preserve primary request URL: {message}"
        );
        assert!(
            !message.contains("disappeared"),
            "error must not claim group disappeared: {message}"
        );
    }

    #[test]
    fn restore_selections_skips_noop_put_and_verifies_via_proxies_map() {
        let media_now = std::sync::Arc::new(Mutex::new("US".to_string()));
        let media_now_srv = std::sync::Arc::clone(&media_now);
        let server = MockServer::spawn(move |method, path, body| match (method, path) {
            ("GET", "/proxies") => {
                let current = media_now_srv.lock().unwrap().clone();
                MockResponse::Json(format!(
                    r#"{{"proxies":{{"PROXY":{{"type":"Selector","now":"HK","all":["HK","JP"]}},"MEDIA":{{"type":"Selector","now":"{current}","all":["US","JP"]}}}}}}"#
                ))
            }
            ("PUT", "/proxies/MEDIA") => {
                let parsed: Value = serde_json::from_str(body).expect("put json");
                if let Some(name) = parsed.get("name").and_then(Value::as_str) {
                    *media_now_srv.lock().unwrap() = name.to_string();
                }
                MockResponse::Status(204, "No Content", "")
            }
            ("GET", "/proxies/PROXY") | ("GET", "/proxies/MEDIA") => MockResponse::Eof,
            _ => MockResponse::Status(404, "Not Found", "{}"),
        });

        let mut strategy = Strategy::default();
        strategy.groups[0].name = "PROXY".into();
        strategy.groups[0].kind = "select".into();
        strategy.groups[0].selected = "HK".into();
        let mut media = strategy.groups[0].clone();
        media.id = "media".into();
        media.name = "MEDIA".into();
        media.selected = "JP".into();
        strategy.groups.push(media);
        strategy.global_selected.clear();

        let (notes, groups) =
            restore_selections_with_groups_at(server.port, &strategy).expect("restore succeeds");
        assert!(notes.is_empty());
        assert_eq!(groups.iter().find(|g| g.name == "PROXY").unwrap().now, "HK");
        assert_eq!(groups.iter().find(|g| g.name == "MEDIA").unwrap().now, "JP");

        let reqs = server.recorded();
        assert_eq!(
            reqs.iter()
                .filter(|(m, p, _)| m == "PUT" && p == "/proxies/PROXY")
                .count(),
            0
        );
        assert_eq!(
            reqs.iter()
                .filter(|(m, p, _)| m == "PUT" && p == "/proxies/MEDIA")
                .count(),
            1
        );
        assert_eq!(
            reqs.iter()
                .filter(|(m, p, _)| m == "GET" && p == "/proxies")
                .count(),
            2
        );
        assert_eq!(
            reqs.iter()
                .filter(|(m, p, _)| m == "GET" && p.starts_with("/proxies/"))
                .count(),
            0
        );
    }

    #[test]
    fn restore_selections_rejects_url_test_group_as_automatic() {
        let server = MockServer::spawn(|method, path, _| match (method, path) {
            ("GET", "/proxies") => MockResponse::Json(
                r#"{"proxies":{"AUTO":{"type":"URLTest","now":"HK","all":["HK","JP"]}}}"#.into(),
            ),
            _ => MockResponse::Status(500, "Internal Server Error", "{}"),
        });

        let mut strategy = Strategy::default();
        strategy.groups[0].name = "AUTO".into();
        strategy.groups[0].kind = "select".into();
        strategy.groups[0].selected = "JP".into();
        strategy.global_selected.clear();

        let err = restore_selections_with_groups_at(server.port, &strategy)
            .expect_err("URLTest group must be rejected as automatic");
        let message = format!("{err:#}");
        assert!(
            message.contains("is automatic and cannot be selected manually"),
            "unexpected error: {message}"
        );

        let reqs = server.recorded();
        assert_eq!(reqs.iter().filter(|(m, _, _)| m == "PUT").count(), 0);
    }
}
