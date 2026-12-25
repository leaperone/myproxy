use std::fmt;
use std::net::IpAddr;
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{bail, Result};
use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum AgentKind {
    Claude,
    Codex,
    #[serde(rename = "agy")]
    Antigravity,
    Cursor,
    Gemini,
    Aider,
    Copilot,
    Windsurf,
    OpenCode,
}

impl AgentKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Claude => "claude",
            Self::Codex => "codex",
            Self::Antigravity => "agy",
            Self::Cursor => "cursor",
            Self::Gemini => "gemini",
            Self::Aider => "aider",
            Self::Copilot => "copilot",
            Self::Windsurf => "windsurf",
            Self::OpenCode => "opencode",
        }
    }

    pub const fn label(self) -> &'static str {
        match self {
            Self::Claude => "Claude",
            Self::Codex => "Codex",
            Self::Antigravity => "Antigravity",
            Self::Cursor => "Cursor",
            Self::Gemini => "Gemini",
            Self::Aider => "Aider",
            Self::Copilot => "Copilot",
            Self::Windsurf => "Windsurf",
            Self::OpenCode => "OpenCode",
        }
    }

    pub fn from_str_loose(value: &str) -> Option<Self> {
        match value.trim().to_ascii_lowercase().as_str() {
            "claude" | "claude-code" => Some(Self::Claude),
            "codex" | "codex-cli" => Some(Self::Codex),
            "agy" | "antigravity" => Some(Self::Antigravity),
            "cursor" => Some(Self::Cursor),
            "gemini" | "gemini-cli" => Some(Self::Gemini),
            "aider" => Some(Self::Aider),
            "copilot" => Some(Self::Copilot),
            "windsurf" => Some(Self::Windsurf),
            "opencode" => Some(Self::OpenCode),
            _ => None,
        }
    }
}

impl fmt::Display for AgentKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct AppIdentity {
    pub key: String,
    pub label: String,
    pub path: String,
    pub agent: Option<AgentKind>,
}

impl AppIdentity {
    pub fn unknown() -> Self {
        Self {
            key: "unknown".to_string(),
            label: "unknown".to_string(),
            path: String::new(),
            agent: None,
        }
    }

    pub fn is_unknown(&self) -> bool {
        self.key == "unknown"
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Inbound {
    Mixed,
    Extension,
    Other,
}

impl Inbound {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Mixed => "mixed",
            Self::Extension => "extension",
            Self::Other => "other",
        }
    }

    pub fn from_str_loose(value: &str) -> Option<Self> {
        match value.trim().to_ascii_lowercase().as_str() {
            "mixed" => Some(Self::Mixed),
            "extension" | "se" | "system-extension" => Some(Self::Extension),
            "other" | "tun" => Some(Self::Other),
            _ => None,
        }
    }

    pub fn from_mihomo(inbound_name: &str, inbound_port: Option<u16>, mixed_port: u16) -> Self {
        let name = inbound_name.trim();
        if name.eq_ignore_ascii_case("myproxy-mixed")
            || name.eq_ignore_ascii_case("mixed")
            || (mixed_port > 0 && inbound_port == Some(mixed_port))
        {
            Self::Mixed
        } else if name.starts_with("myproxy-network-extension") {
            Self::Extension
        } else {
            Self::Other
        }
    }
}

impl fmt::Display for Inbound {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ConnectionSample {
    pub id: String,
    pub upload: u64,
    pub download: u64,
    pub host: String,
    pub destination_ip: String,
    pub destination_port: Option<u16>,
    pub network: String,
    pub chains: Vec<String>,
    pub rule: String,
    pub rule_payload: String,
    pub source_ip: String,
    pub source_port: Option<u16>,
    pub inbound_port: Option<u16>,
    pub inbound_name: String,
    pub process: String,
    pub process_path: String,
    pub start: String,
}

impl ConnectionSample {
    pub fn normalized_host(&self) -> String {
        let host = self.host.trim().trim_end_matches('.').to_ascii_lowercase();
        if !host.is_empty() {
            return host;
        }
        let ip = self.destination_ip.trim();
        if !ip.is_empty() {
            return ip.to_string();
        }
        "unknown".to_string()
    }

    pub fn formatted_dest(&self) -> String {
        let base = if !self.host.trim().is_empty() {
            self.host.trim()
        } else if !self.destination_ip.trim().is_empty() {
            self.destination_ip.trim()
        } else {
            "—"
        };
        match self.destination_port {
            Some(p) if p > 0 => format!("{base}:{p}"),
            _ => base.to_string(),
        }
    }

    pub fn formatted_network(&self) -> String {
        let net = self.network.trim();
        if net.is_empty() {
            "—".to_string()
        } else {
            net.to_ascii_uppercase()
        }
    }

    pub fn formatted_chain(&self) -> String {
        if self.chains.is_empty() {
            "—".to_string()
        } else {
            self.chains
                .iter()
                .rev()
                .map(String::as_str)
                .collect::<Vec<_>>()
                .join(" → ")
        }
    }

    pub fn formatted_rule(&self) -> String {
        let rule = self.rule.trim();
        let payload = self.rule_payload.trim();
        if rule.is_empty() {
            String::new()
        } else if payload.is_empty() {
            rule.to_string()
        } else {
            format!("{rule}({payload})")
        }
    }

    pub fn is_loopback_source(&self) -> bool {
        let raw = self.source_ip.trim();
        let Ok(ip) = raw.parse::<IpAddr>() else {
            return false;
        };
        match ip {
            IpAddr::V4(v4) => v4.is_loopback(),
            IpAddr::V6(v6) => {
                v6.is_loopback() || v6.to_ipv4_mapped().is_some_and(|v4| v4.is_loopback())
            }
        }
    }

    pub fn start_unix(&self) -> Option<i64> {
        parse_rfc3339_utc(&self.start)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum GroupBy {
    App,
    Agent,
    Host,
    Chain,
    Inbound,
}

impl GroupBy {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::App => "app",
            Self::Agent => "agent",
            Self::Host => "host",
            Self::Chain => "chain",
            Self::Inbound => "inbound",
        }
    }

    pub fn from_str_loose(value: &str) -> Result<Self> {
        match value.trim().to_ascii_lowercase().as_str() {
            "app" => Ok(Self::App),
            "agent" => Ok(Self::Agent),
            "host" => Ok(Self::Host),
            "chain" => Ok(Self::Chain),
            "inbound" => Ok(Self::Inbound),
            other => bail!("unsupported group-by value '{other}' (expected app|agent|host|chain|inbound)"),
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ConnectionSort {
    #[default]
    BytesDesc,
    StartedDesc,
}

impl ConnectionSort {
    pub fn from_str_loose(value: &str) -> Result<Self> {
        match value.trim().to_ascii_lowercase().as_str() {
            "bytes" | "bytes_desc" | "total" => Ok(Self::BytesDesc),
            "start" | "started" | "started_desc" | "time" => Ok(Self::StartedDesc),
            other => bail!("unsupported sort '{other}' (expected bytes|start)"),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TimeRange {
    pub from: i64,
    pub to: i64,
}

impl TimeRange {
    pub fn new(from: i64, to: i64) -> Result<Self> {
        if to < from {
            bail!("invalid time range: 'to' ({to}) is earlier than 'from' ({from})");
        }
        Ok(Self { from, to })
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrafficFilter {
    pub app: Option<String>,
    pub agent: Option<AgentKind>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub non_agent: bool,
    pub host: Option<String>,
    pub chain: Option<String>,
    pub inbound: Option<Inbound>,
}

impl TrafficFilter {
    pub fn is_empty(&self) -> bool {
        self.app.is_none()
            && self.agent.is_none()
            && !self.non_agent
            && self.host.is_none()
            && self.chain.is_none()
            && self.inbound.is_none()
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SummaryRow {
    pub key: String,
    pub label: String,
    pub agent: Option<AgentKind>,
    pub up: u64,
    pub down: u64,
    pub connections: u64,
}

impl SummaryRow {
    pub fn total_bytes(&self) -> u64 {
        self.up.saturating_add(self.down)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TimelinePoint {
    pub ts: i64,
    pub up: u64,
    pub down: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TimelineSeries {
    pub key: String,
    pub label: String,
    pub agent: Option<AgentKind>,
    pub total_up: u64,
    pub total_down: u64,
    pub points: Vec<TimelinePoint>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Timeline {
    pub bucket_secs: i64,
    pub buckets: Vec<i64>,
    pub series: Vec<TimelineSeries>,
    pub unattributed: Vec<TimelinePoint>,
}

impl Timeline {
    pub fn empty(bucket_secs: i64) -> Self {
        Self {
            bucket_secs,
            buckets: Vec::new(),
            series: Vec::new(),
            unattributed: Vec::new(),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConnectionRecord {
    pub id: String,
    pub app: String,
    pub app_label: String,
    pub agent: Option<AgentKind>,
    pub host: String,
    pub dest: String,
    pub network: String,
    pub chain: String,
    pub rule: String,
    pub inbound: Inbound,
    pub started_at: i64,
    pub ended_at: Option<i64>,
    pub up: u64,
    pub down: u64,
}

impl ConnectionRecord {
    pub fn total_bytes(&self) -> u64 {
        self.up.saturating_add(self.down)
    }
}

pub fn now_unix_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

pub fn floor_div(value: i64, step: i64) -> i64 {
    value.div_euclid(step) * step
}

pub fn floor_minute(ts: i64) -> i64 {
    floor_div(ts, 60)
}

/// Parses human durations such as `30s`, `15m`, `24h`, `7d`, `1w`, or compound `1h30m`.
pub fn parse_duration_secs(input: &str) -> Result<i64> {
    let s = input.trim();
    if s.is_empty() {
        bail!("empty duration");
    }
    let bytes = s.as_bytes();
    let mut i = 0usize;
    let mut total: i64 = 0;
    let mut parsed_any = false;
    while i < bytes.len() {
        let start_num = i;
        while i < bytes.len() && bytes[i].is_ascii_digit() {
            i += 1;
        }
        if i == start_num {
            bail!("invalid duration '{input}': expected digits before unit");
        }
        let num: i64 = s[start_num..i]
            .parse()
            .map_err(|_| anyhow::anyhow!("invalid duration number in '{input}'"))?;
        let start_unit = i;
        while i < bytes.len() && bytes[i].is_ascii_alphabetic() {
            i += 1;
        }
        if i == start_unit {
            bail!("invalid duration '{input}': missing unit (use s, m, h, d, w)");
        }
        let unit = &s[start_unit..i];
        let mult: i64 = match unit.to_ascii_lowercase().as_str() {
            "s" | "sec" | "secs" => 1,
            "m" | "min" | "mins" => 60,
            "h" | "hr" | "hrs" => 3600,
            "d" | "day" | "days" => 86_400,
            "w" | "wk" | "wks" => 7 * 86_400,
            _ => bail!("invalid duration unit '{unit}' in '{input}' (expected s, m, h, d, w)"),
        };
        let part = num
            .checked_mul(mult)
            .ok_or_else(|| anyhow::anyhow!("duration overflow in '{input}'"))?;
        total = total
            .checked_add(part)
            .ok_or_else(|| anyhow::anyhow!("duration overflow in '{input}'"))?;
        parsed_any = true;
    }
    if !parsed_any || total <= 0 {
        bail!("duration must be positive: '{input}'");
    }
    Ok(total)
}

/// Parses an epoch timestamp (seconds), RFC3339/ISO-8601 timestamp, `now`, or `-<duration>`.
pub fn parse_timestamp(input: &str, now_unix: i64) -> Result<i64> {
    let s = input.trim();
    if s.is_empty() {
        bail!("empty timestamp");
    }
    if s.eq_ignore_ascii_case("now") {
        return Ok(now_unix);
    }
    if let Some(rel) = s.strip_prefix('-') {
        let secs = parse_duration_secs(rel)?;
        return Ok(now_unix.saturating_sub(secs));
    }
    if s.bytes().all(|b| b.is_ascii_digit()) {
        let epoch: i64 = s
            .parse()
            .map_err(|_| anyhow::anyhow!("invalid unix timestamp '{input}'"))?;
        return Ok(epoch);
    }
    if let Some(ts) = parse_rfc3339_utc(s) {
        return Ok(ts);
    }
    bail!("invalid timestamp '{input}' (expected unix epoch seconds, RFC3339, 'now', or '-<duration>')")
}

/// Parses RFC3339 / ISO-8601 timestamps (with `Z` or `±HH:MM` offset, optional fractional seconds)
/// and `YYYY-MM-DD` dates (UTC midnight) into unix epoch seconds.
pub fn parse_rfc3339_utc(input: &str) -> Option<i64> {
    let s = input.trim();
    if s.len() == 10 && s.as_bytes().get(4) == Some(&b'-') && s.as_bytes().get(7) == Some(&b'-') {
        let year: i32 = s.get(0..4)?.parse().ok()?;
        let month: u32 = s.get(5..7)?.parse().ok()?;
        let day: u32 = s.get(8..10)?.parse().ok()?;
        return unix_from_civil(year, month, day, 0, 0, 0);
    }
    if s.len() < 19 {
        return None;
    }
    let sep = *s.as_bytes().get(10)?;
    if sep != b'T' && sep != b't' && sep != b' ' {
        return None;
    }
    if s.as_bytes().get(4) != Some(&b'-')
        || s.as_bytes().get(7) != Some(&b'-')
        || s.as_bytes().get(13) != Some(&b':')
        || s.as_bytes().get(16) != Some(&b':')
    {
        return None;
    }
    let year: i32 = s.get(0..4)?.parse().ok()?;
    let month: u32 = s.get(5..7)?.parse().ok()?;
    let day: u32 = s.get(8..10)?.parse().ok()?;
    let hour: u32 = s.get(11..13)?.parse().ok()?;
    let min: u32 = s.get(14..16)?.parse().ok()?;
    let sec: u32 = s.get(17..19)?.parse().ok()?;
    let unix = unix_from_civil(year, month, day, hour, min, sec)?;
    let rest = s.get(19..).unwrap_or("");
    let offset = parse_tz_offset(rest)?;
    Some(unix - offset)
}

fn parse_tz_offset(rest: &str) -> Option<i64> {
    let mut tail = rest;
    if let Some(after_dot) = tail.strip_prefix('.') {
        let digits = after_dot
            .bytes()
            .take_while(|b| b.is_ascii_digit())
            .count();
        if digits == 0 {
            return None;
        }
        tail = &after_dot[digits..];
    }
    if tail.is_empty() || tail.eq_ignore_ascii_case("Z") {
        return Some(0);
    }
    let sign: i64 = match tail.as_bytes().first()? {
        b'+' => 1,
        b'-' => -1,
        _ => return None,
    };
    let body = &tail[1..];
    let (hours, minutes): (i64, i64) = if body.len() == 5 && body.as_bytes()[2] == b':' {
        (body.get(0..2)?.parse().ok()?, body.get(3..5)?.parse().ok()?)
    } else if body.len() == 4 {
        (body.get(0..2)?.parse().ok()?, body.get(2..4)?.parse().ok()?)
    } else {
        return None;
    };
    if !(0..=23).contains(&hours) || !(0..=59).contains(&minutes) {
        return None;
    }
    Some(sign * (hours * 3600 + minutes * 60))
}

fn unix_from_civil(y: i32, m: u32, d: u32, hh: u32, mm: u32, ss: u32) -> Option<i64> {
    if !(1..=12).contains(&m) || !(1..=31).contains(&d) || hh > 23 || mm > 59 || ss > 60 {
        return None;
    }
    let max_day = days_in_month(y, m);
    if d > max_day {
        return None;
    }
    let mut y = i64::from(y);
    let m = i64::from(m);
    let d = i64::from(d);
    if m <= 2 {
        y -= 1;
    }
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let mp = if m > 2 { m - 3 } else { m + 9 };
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468;
    Some(days * 86_400 + i64::from(hh) * 3600 + i64::from(mm) * 60 + i64::from(ss))
}

fn days_in_month(year: i32, month: u32) -> u32 {
    let leap = (year % 4 == 0 && year % 100 != 0) || (year % 400 == 0);
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if leap => 29,
        2 => 28,
        _ => 0,
    }
}

/// Converts unix seconds to `(year, month, day, hour, minute, second)` in UTC.
pub fn civil_from_unix(ts: i64) -> (i32, u32, u32, u32, u32, u32) {
    let days = ts.div_euclid(86_400);
    let secs = ts.rem_euclid(86_400) as u32;
    let hour = secs / 3600;
    let min = (secs % 3600) / 60;
    let sec = secs % 60;

    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = (y + if m <= 2 { 1 } else { 0 }) as i32;
    (year, m as u32, d as u32, hour, min, sec)
}

pub fn format_rfc3339_utc(ts: i64) -> String {
    let (y, m, d, hh, mm, ss) = civil_from_unix(ts);
    format!("{y:04}-{m:02}-{d:02}T{hh:02}:{mm:02}:{ss:02}Z")
}

pub fn format_short_utc(ts: i64) -> String {
    let (y, m, d, hh, mm, ss) = civil_from_unix(ts);
    format!("{y:04}-{m:02}-{d:02} {hh:02}:{mm:02}:{ss:02}Z")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_durations_single_and_compound() {
        assert_eq!(parse_duration_secs("30s").unwrap(), 30);
        assert_eq!(parse_duration_secs("15m").unwrap(), 900);
        assert_eq!(parse_duration_secs("24h").unwrap(), 86_400);
        assert_eq!(parse_duration_secs("7d").unwrap(), 7 * 86_400);
        assert_eq!(parse_duration_secs("2w").unwrap(), 14 * 86_400);
        assert_eq!(parse_duration_secs("1h30m").unwrap(), 5400);
        assert_eq!(parse_duration_secs("1d2h3m4s").unwrap(), 86_400 + 7200 + 180 + 4);
        assert!(parse_duration_secs("").is_err());
        assert!(parse_duration_secs("0m").is_err());
        assert!(parse_duration_secs("15").is_err());
        assert!(parse_duration_secs("-5m").is_err());
        assert!(parse_duration_secs("10x").is_err());
    }

    #[test]
    fn parses_and_formats_rfc3339_roundtrip() {
        let ts = parse_rfc3339_utc("2026-12-25T15:04:05Z").unwrap();
        assert_eq!(format_rfc3339_utc(ts), "2026-12-25T15:04:05Z");

        let ts_offset = parse_rfc3339_utc("2026-12-25T23:04:05.987654+08:00").unwrap();
        assert_eq!(ts_offset, ts);

        let leap = parse_rfc3339_utc("2024-02-29T00:00:00Z").unwrap();
        assert_eq!(format_rfc3339_utc(leap), "2024-02-29T00:00:00Z");
        assert!(parse_rfc3339_utc("2025-02-29T00:00:00Z").is_none());

        assert_eq!(parse_timestamp("1735142400", 2000).unwrap(), 1_735_142_400);
        assert_eq!(parse_timestamp("now", 2000).unwrap(), 2000);
        assert_eq!(parse_timestamp("-15m", 2000).unwrap(), 1100);
    }

    #[test]
    fn detects_loopback_and_inbounds() {
        let mut s = ConnectionSample::default();
        s.source_ip = "127.0.0.1".into();
        assert!(s.is_loopback_source());
        s.source_ip = "::1".into();
        assert!(s.is_loopback_source());
        s.source_ip = "::ffff:127.0.0.1".into();
        assert!(s.is_loopback_source());
        s.source_ip = "192.168.1.5".into();
        assert!(!s.is_loopback_source());

        assert_eq!(Inbound::from_mihomo("myproxy-mixed", Some(7890), 7890), Inbound::Mixed);
        assert_eq!(Inbound::from_mihomo("", Some(7891), 7891), Inbound::Mixed);
        assert_eq!(
            Inbound::from_mihomo("myproxy-network-extension-socks-ipv4", Some(7892), 7891),
            Inbound::Extension
        );
        assert_eq!(Inbound::from_mihomo("tun", None, 7891), Inbound::Other);
    }
}
