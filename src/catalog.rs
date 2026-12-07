use std::collections::{HashMap, HashSet};
use std::fs;
use std::process::Command;

use anyhow::{bail, Context, Result};
use base64::Engine;
use regex::Regex;
use serde::{Deserialize, Serialize};

use crate::log;
use crate::paths;
use crate::strategy::Strategy;

const SUBSCRIPTION_CURL_MAX_TIME: &str = "8";
const SUBSCRIPTION_CURL_CONNECT_TIMEOUT: &str = "3";

pub use crate::strategy::{node_display_name, node_display_prefix, strip_node_display_prefix, NODE_DISPLAY_SEP};

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct Catalog {
    pub nodes: Vec<Node>,
    pub excluded: Vec<Excluded>,
    #[serde(default)]
    pub subscription_urls: HashMap<String, String>,
    #[serde(default)]
    pub exclude_filter: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Node {
    pub name: String,
    pub subscription: String,
    pub raw: serde_yaml::Value,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Excluded {
    pub name: String,
    pub subscription: String,
    pub reason: String,
}

impl Strategy {
    /// Candidate validation uses the catalog that will actually be applied.
    /// Saved intent may refer to nodes from subscriptions that have not refreshed yet.
    pub fn validate_catalog(&self, catalog: &Catalog) -> Result<()> {
        catalog.validate()?;
        let group_names: HashSet<String> = self
            .groups
            .iter()
            .map(|group| group.name.to_ascii_lowercase())
            .collect();
        for node in &catalog.nodes {
            if group_names.contains(&node.name.to_ascii_lowercase()) {
                anyhow::bail!("node name conflicts with a group: {}", node.name);
            }
        }
        let node_names: HashSet<&str> = catalog.nodes.iter().map(|node| node.name.as_str()).collect();
        let has_node = |name: &str| node_names.contains(name);
        for set in &self.rule_sets {
            self.validate_target(&set.via, Some(&has_node))
                .with_context(|| format!("rule {} target", set.name))?;
        }
        if matches!(
            self.routing_profile,
            crate::strategy::RoutingProfile::Group | crate::strategy::RoutingProfile::Chinadirect
        ) {
            self.validate_target(&self.unmatched_via, Some(&has_node))
                .context("unmatched target")?;
        }
        // Historical selector picks are checked against live members when restored;
        // a removed subscription node must not prevent a safe default from loading.
        Ok(())
    }
}

impl Catalog {
    pub fn load() -> Result<Self> {
        let path = paths::catalog_path()?;
        if !path.exists() {
            return Ok(Self::default());
        }
        let data = fs::read_to_string(&path)?;
        let catalog: Self = serde_json::from_str(&data).context("parse catalog.json")?;
        catalog.validate()?;
        Ok(catalog)
    }

    pub fn save(&self) -> Result<()> {
        self.validate()?;
        let path = paths::catalog_path()?;
        paths::atomic_write(&path, serde_json::to_string_pretty(self)?.as_bytes())?;
        Ok(())
    }

    pub fn validate(&self) -> Result<()> {
        let mut names = HashMap::new();
        for node in &self.nodes {
            if node.name.trim().is_empty()
                || node.name != node.name.trim()
                || node.name.chars().any(|ch| ch == ',' || ch.is_control())
                || crate::strategy::reserved_proxy_name(&node.name)
            {
                bail!("invalid node name in subscription {}", node.subscription);
            }
            if let Some(previous) = names.insert(&node.name, &node.subscription) {
                bail!(
                    "duplicate node name {} in subscriptions {} and {}",
                    node.name,
                    previous,
                    node.subscription
                );
            }
            if node.raw.get("name").and_then(serde_yaml::Value::as_str) != Some(node.name.as_str())
            {
                bail!(
                    "catalog node name does not match proxy config in subscription {}",
                    node.subscription
                );
            }
        }
        Ok(())
    }

    pub fn subscription_warning(&self, subscription: &str) -> Option<String> {
        if !self.excluded.iter().any(|item| {
            item.subscription == subscription && item.reason.starts_with("fetch failed:")
        }) {
            return None;
        }
        let cached = self
            .nodes
            .iter()
            .filter(|node| node.subscription == subscription)
            .count();
        Some(if cached == 0 {
            "刷新失败，无可用缓存节点".into()
        } else {
            format!("刷新失败，沿用 {cached} 个缓存节点")
        })
    }

    pub fn fetch_failure_count(&self) -> usize {
        let mut failed: HashSet<&str> = HashSet::new();
        for item in &self.excluded {
            if item.reason.starts_with("fetch failed:")
                && self.subscription_urls.contains_key(&item.subscription)
            {
                failed.insert(item.subscription.as_str());
            }
        }
        failed.len()
    }

    pub fn filter_excluded_count(&self) -> usize {
        self.excluded
            .iter()
            .filter(|item| !item.reason.starts_with("fetch failed:"))
            .count()
    }

    pub fn refresh_warnings(&self) -> Vec<String> {
        let mut subscriptions: Vec<_> = self.subscription_urls.keys().collect();
        subscriptions.sort();
        subscriptions
            .into_iter()
            .filter_map(|name| {
                self.subscription_warning(name)
                    .map(|message| format!("{name}: {message}"))
            })
            .collect()
    }

    pub fn matches_strategy(&self, strategy: &Strategy) -> bool {
        if strategy.subscriptions.is_empty() && self.nodes.is_empty() {
            return true;
        }
        self.exclude_filter == strategy.exclude_filter
            && self.subscription_urls.len() == strategy.subscriptions.len()
            && strategy
                .subscriptions
                .iter()
                .all(|sub| self.subscription_urls.get(&sub.name) == Some(&sub.url))
    }
}

pub fn refresh(strategy: &Strategy, mixed_port: Option<u16>) -> Result<Catalog> {
    strategy.validate()?;
    let exclude = Regex::new(&strategy.exclude_filter)
        .context("invalid exclude_filter regex")
        .inspect_err(|err| log::error("catalog", format!("{err:#}")))?;
    let previous = Catalog::load().unwrap_or_default();
    let cache_filter_matches = previous.exclude_filter == strategy.exclude_filter;
    let mut catalog = Catalog::default();
    log::debug(
        "catalog",
        format!("refresh {} subscriptions", strategy.subscriptions.len()),
    );

    for sub in &strategy.subscriptions {
        match fetch_proxies(&sub.name, &sub.url, mixed_port) {
            Ok(proxies) => {
                let before = catalog.nodes.len();
                for raw in proxies {
                    let original = raw
                        .get("name")
                        .and_then(serde_yaml::Value::as_str)
                        .filter(|name| !name.trim().is_empty())
                        .with_context(|| {
                            format!("subscription {} contains a proxy without a name", sub.name)
                        })?
                        .to_string();
                    if !strategy.exclude_filter.is_empty() && exclude.is_match(&original) {
                        catalog.excluded.push(Excluded {
                            name: original,
                            subscription: sub.name.clone(),
                            reason: "exclude_filter".into(),
                        });
                        continue;
                    }
                    let mut prefixed = raw.clone();
                    let name = node_display_name(&sub.name, &original);
                    if let serde_yaml::Value::Mapping(map) = &mut prefixed {
                        map.insert(
                            serde_yaml::Value::String("name".into()),
                            serde_yaml::Value::String(name.clone()),
                        );
                    }
                    catalog.nodes.push(Node {
                        name,
                        subscription: sub.name.clone(),
                        raw: prefixed,
                    });
                }
                log::debug(
                    "catalog",
                    format!("{} kept {} nodes", sub.name, catalog.nodes.len() - before),
                );
            }
            Err(err) => {
                log::warn("catalog", format!("fetch {} failed: {err:#}", sub.name));
                let unique_name = strategy
                    .subscriptions
                    .iter()
                    .filter(|candidate| candidate.name == sub.name)
                    .count()
                    == 1;
                let reused = if cache_filter_matches
                    && unique_name
                    && previous.subscription_urls.get(&sub.name) == Some(&sub.url)
                {
                    previous
                        .nodes
                        .iter()
                        .filter(|node| node.subscription == sub.name)
                        .cloned()
                        .collect::<Vec<_>>()
                } else {
                    Vec::new()
                };
                if !reused.is_empty() {
                    log::info(
                        "catalog",
                        format!(
                            "{} reused {} cached nodes after fetch failure",
                            sub.name,
                            reused.len()
                        ),
                    );
                    catalog.nodes.extend(reused);
                }
                catalog.excluded.push(Excluded {
                    name: format!("<{}>", sub.name),
                    subscription: sub.name.clone(),
                    reason: format!("fetch failed: {err:#}"),
                });
            }
        }
    }

    catalog.exclude_filter = strategy.exclude_filter.clone();
    catalog.subscription_urls = strategy
        .subscriptions
        .iter()
        .map(|sub| (sub.name.clone(), sub.url.clone()))
        .collect();

    catalog.save()?;
    log::info(
        "catalog",
        format!(
            "refresh nodes={} excluded={}",
            catalog.nodes.len(),
            catalog.excluded.len()
        ),
    );
    Ok(catalog)
}

fn fetch_proxies(name: &str, url: &str, mixed_port: Option<u16>) -> Result<Vec<serde_yaml::Value>> {
    let body = if let Some(path) = url.strip_prefix("file://") {
        fs::read_to_string(path).with_context(|| format!("read {name}"))?
    } else if url.starts_with("http://") || url.starts_with("https://") {
        fetch_http_body(name, url, mixed_port)?
    } else {
        fs::read_to_string(url).with_context(|| format!("read {name}"))?
    };
    parse_subscription(&body)
}

fn fetch_http_body(name: &str, url: &str, mixed_port: Option<u16>) -> Result<String> {
    // curl is available on macOS and lets us force IPv4. Do not start a second
    // direct attempt: a broken DNS/IPv6 path would otherwise pay the full
    // timeout twice and make Apply appear hung. A transport failure may still
    // succeed through the already applied Mixed listener. That retry uses the
    // caller's Mixed port only after the controller accepts our secret.
    match fetch_http_body_curl(url, None) {
        Ok(body) => Ok(body),
        Err(err) if transport_curl_failure(&err.to_string()) => {
            let Some(proxy) = applied_mixed_proxy(mixed_port) else {
                return Err(err).context(format!("GET {name} via IPv4 curl"));
            };
            log::info(
                "catalog",
                format!("{name} direct fetch failed, retrying via Mixed"),
            );
            match fetch_http_body_curl(url, Some(&proxy)) {
                Ok(body) => Ok(body),
                Err(proxy_err) => {
                    bail!("GET {name} via IPv4 curl: {err:#}; Mixed retry: {proxy_err:#}")
                }
            }
        }
        Err(err) => Err(err).context(format!("GET {name} via IPv4 curl")),
    }
}

fn applied_mixed_proxy(mixed_port: Option<u16>) -> Option<String> {
    let port = mixed_port?;
    crate::controller::ready(port).ok()?;
    Some(format!("http://127.0.0.1:{port}"))
}

fn fetch_http_body_curl(url: &str, proxy: Option<&str>) -> Result<String> {
    let mut command = Command::new("curl");
    command.args([
        "-fsSL",
        "--ipv4",
        "-A",
        "clash.meta",
        "--max-time",
        SUBSCRIPTION_CURL_MAX_TIME,
        "--connect-timeout",
        SUBSCRIPTION_CURL_CONNECT_TIMEOUT,
    ]);
    if let Some(proxy) = proxy {
        command.args(["--proxy", proxy]);
    }
    let output = command.arg(url).output().context("spawn curl")?;
    if !output.status.success() {
        bail!("{}", curl_failure_detail(&output.stderr, url));
    }
    String::from_utf8(output.stdout).context("curl body is not UTF-8")
}

fn curl_failure_detail(stderr: &[u8], url: &str) -> String {
    let text = String::from_utf8_lossy(stderr);
    let line = text
        .lines()
        .map(str::trim)
        .find(|line| !line.is_empty())
        .unwrap_or("curl failed");
    let detail = line.strip_prefix("curl: ").unwrap_or(line);
    let detail = if url.is_empty() {
        detail.to_string()
    } else {
        detail.replace(url, "<subscription>")
    };
    detail.chars().take(240).collect()
}

fn transport_curl_failure(detail: &str) -> bool {
    matches!(
        detail.split_whitespace().next(),
        Some("(6)" | "(7)" | "(28)" | "(35)" | "(52)" | "(56)")
    )
}

fn parse_subscription(body: &str) -> Result<Vec<serde_yaml::Value>> {
    let trimmed = body.trim();
    if trimmed.is_empty() {
        bail!("empty subscription body");
    }
    if let Ok(proxies) = proxies_from_yaml(trimmed) {
        return Ok(proxies);
    }
    let decoded = base64::engine::general_purpose::STANDARD
        .decode(trimmed.replace(['\n', '\r', ' '], ""))
        .or_else(|_| {
            base64::engine::general_purpose::URL_SAFE_NO_PAD
                .decode(trimmed.replace(['\n', '\r', ' '], ""))
        });
    if let Ok(bytes) = decoded {
        if let Ok(text) = String::from_utf8(bytes) {
            if let Ok(proxies) = proxies_from_yaml(&text) {
                return Ok(proxies);
            }
        }
    }
    bail!("subscription is not Clash YAML or base64 YAML");
}

fn proxies_from_yaml(text: &str) -> Result<Vec<serde_yaml::Value>> {
    let value: serde_yaml::Value = serde_yaml::from_str(text)?;
    match value {
        serde_yaml::Value::Mapping(map) => {
            let proxies = map
                .get(serde_yaml::Value::String("proxies".into()))
                .cloned()
                .context("YAML has no proxies key")?;
            match proxies {
                serde_yaml::Value::Sequence(items) => Ok(items),
                _ => bail!("proxies is not a list"),
            }
        }
        serde_yaml::Value::Sequence(items) => Ok(items),
        _ => bail!("unexpected YAML root"),
    }
}

pub fn known_node_names(catalog: &Catalog) -> HashSet<&str> {
    catalog.nodes.iter().map(|node| node.name.as_str()).collect()
}

pub fn resolve_group_members(group: &crate::strategy::Group, catalog: &Catalog) -> Vec<String> {
    if group.include.is_empty() {
        let empty: HashSet<&str> = HashSet::new();
        return resolve_group_members_inner(group, catalog, &empty);
    }
    let known = known_node_names(catalog);
    resolve_group_members_inner(group, catalog, &known)
}

pub fn resolve_group_members_with_known(
    group: &crate::strategy::Group,
    catalog: &Catalog,
    known: &HashSet<&str>,
) -> Vec<String> {
    resolve_group_members_inner(group, catalog, known)
}

fn resolve_group_members_inner(
    group: &crate::strategy::Group,
    catalog: &Catalog,
    known: &HashSet<&str>,
) -> Vec<String> {
    // Pin order is fallback/select priority. Do not alpha-sort: flag-prefixed
    // names would otherwise become the implicit first member.
    let mut names: Vec<String> = Vec::new();
    let mut seen: HashSet<&str> = HashSet::new();
    let excluded: HashSet<&str> = group.exclude.iter().map(String::as_str).collect();
    for pin in &group.include {
        if !known.contains(pin.as_str()) || excluded.contains(pin.as_str()) {
            continue;
        }
        if seen.insert(pin.as_str()) {
            names.push(pin.clone());
        }
    }
    let name_contains = compiled_patterns(&group.name_contains);
    let name_excludes = compiled_patterns(&group.name_excludes);
    let needs_chars = name_contains.iter().any(NamePattern::is_wildcard)
        || name_excludes.iter().any(NamePattern::is_wildcard);
    let mut char_buf: Vec<char> = Vec::new();
    for node in &catalog.nodes {
        if seen.contains(node.name.as_str()) {
            continue;
        }
        if group_accepts(
            group,
            node,
            &excluded,
            &name_contains,
            &name_excludes,
            needs_chars,
            &mut char_buf,
        ) {
            seen.insert(&node.name);
            names.push(node.name.clone());
        }
    }
    names
}

/// Pins whose node no longer exists in the catalog; resolution skips them.
pub fn missing_pins<'a>(group: &'a crate::strategy::Group, catalog: &Catalog) -> Vec<&'a str> {
    if group.include.is_empty() {
        return Vec::new();
    }
    let known = known_node_names(catalog);
    missing_pins_with_known(group, &known)
}

pub fn missing_pins_with_known<'a>(
    group: &'a crate::strategy::Group,
    known: &HashSet<&str>,
) -> Vec<&'a str> {
    group
        .include
        .iter()
        .map(String::as_str)
        .filter(|pin| !known.contains(pin))
        .collect()
}

enum NamePattern {
    Substring(String),
    Wildcard(Vec<char>),
}

impl NamePattern {
    fn is_wildcard(&self) -> bool {
        matches!(self, Self::Wildcard(_))
    }

    fn matches(&self, text: &str, text_chars: &[char]) -> bool {
        match self {
            Self::Substring(sub) => text.contains(sub.as_str()),
            Self::Wildcard(pat) => wildcard_match(pat, text_chars),
        }
    }
}

fn compiled_patterns(patterns: &[String]) -> Vec<NamePattern> {
    patterns
        .iter()
        .filter_map(|pattern| {
            let lowered = pattern.trim().to_lowercase();
            if lowered.is_empty() {
                return None;
            }
            if lowered.contains('*') || lowered.contains('?') {
                Some(NamePattern::Wildcard(lowered.chars().collect()))
            } else {
                Some(NamePattern::Substring(lowered))
            }
        })
        .collect()
}

pub fn count_group_members(group: &crate::strategy::Group, catalog: &Catalog) -> usize {
    resolve_group_members(group, catalog).len()
}

fn group_accepts(
    group: &crate::strategy::Group,
    node: &Node,
    excluded: &HashSet<&str>,
    name_contains: &[NamePattern],
    name_excludes: &[NamePattern],
    needs_chars: bool,
    char_buf: &mut Vec<char>,
) -> bool {
    if excluded.contains(node.name.as_str()) {
        return false;
    }
    if !source_matches(group, node) {
        return false;
    }
    if name_excludes.is_empty() && group.all_nodes {
        return true;
    }
    if name_excludes.is_empty() && name_contains.is_empty() {
        return false;
    }
    let text = node.name.to_lowercase();
    if needs_chars {
        char_buf.clear();
        char_buf.extend(text.chars());
    }
    if name_excludes
        .iter()
        .any(|pattern| pattern.matches(&text, char_buf))
    {
        return false;
    }
    if group.all_nodes {
        return true;
    }
    name_contains
        .iter()
        .any(|pattern| pattern.matches(&text, char_buf))
}

fn wildcard_match(pattern: &[char], value: &[char]) -> bool {
    let (mut p, mut v) = (0usize, 0usize);
    let (mut star, mut star_v) = (None, 0usize);
    while v < value.len() {
        if p < pattern.len() && (pattern[p] == '?' || pattern[p] == value[v]) {
            p += 1;
            v += 1;
        } else if p < pattern.len() && pattern[p] == '*' {
            star = Some(p);
            p += 1;
            star_v = v;
        } else if let Some(s) = star {
            p = s + 1;
            star_v += 1;
            v = star_v;
        } else {
            return false;
        }
    }
    while p < pattern.len() && pattern[p] == '*' {
        p += 1;
    }
    p == pattern.len()
}

fn source_matches(group: &crate::strategy::Group, node: &Node) -> bool {
    if group.sources.is_empty() {
        return true;
    }
    group
        .sources
        .iter()
        .any(|source| source.eq_ignore_ascii_case(&node.subscription))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fetch_failures_are_not_counted_as_filter_excludes() {
        let catalog = Catalog {
            nodes: vec![Node {
                name: "HK".into(),
                subscription: "A".into(),
                raw: serde_yaml::from_str("name: HK").expect("yaml"),
            }],
            excluded: vec![
                Excluded {
                    name: "*".into(),
                    subscription: "A".into(),
                    reason: "fetch failed: timeout".into(),
                },
                Excluded {
                    name: "广告".into(),
                    subscription: "B".into(),
                    reason: "exclude_filter".into(),
                },
            ],
            subscription_urls: HashMap::from([
                ("A".into(), "https://example.invalid/a".into()),
                ("B".into(), "https://example.invalid/b".into()),
            ]),
            exclude_filter: String::new(),
        };
        assert_eq!(catalog.fetch_failure_count(), 1);
        assert_eq!(catalog.filter_excluded_count(), 1);
        assert!(catalog.subscription_warning("A").is_some());
        assert!(catalog.subscription_warning("B").is_none());
    }

    #[test]
    fn curl_failure_detail_keeps_the_timeout_reason_and_hides_the_url() {
        let url = "https://sub.example/secret";
        let stderr = format!("curl: (28) Operation timed out for {url} after 8005 milliseconds\n");
        let detail = curl_failure_detail(stderr.as_bytes(), url);
        assert_eq!(
            detail,
            "(28) Operation timed out for <subscription> after 8005 milliseconds"
        );
        assert!(!detail.contains(url));
    }

    #[test]
    fn only_transport_curl_failures_retry_through_mixed() {
        assert!(transport_curl_failure(
            "(28) Operation timed out after 8005 milliseconds"
        ));
        assert!(transport_curl_failure("(7) Failed to connect"));
        assert!(!transport_curl_failure(
            "(22) The requested URL returned error: 404"
        ));
        assert!(!transport_curl_failure("curl body is not UTF-8"));
    }

    #[test]
    fn node_display_name_uses_middle_dot_sep() {
        assert_eq!(node_display_name("HK", "东京"), "HK · 东京");
        assert_eq!(node_display_prefix("HK"), "HK · ");
        assert_eq!(strip_node_display_prefix("HK · 东京", "HK"), Some("东京"));
        assert_eq!(strip_node_display_prefix("HK · X · n", "HK"), Some("X · n"));
        assert_eq!(strip_node_display_prefix("A · X · n", "A · X"), Some("n"));
        assert_eq!(strip_node_display_prefix("other", "HK"), None);
    }

    #[test]
    fn group_members_keep_pin_order_and_pattern_semantics() {
        let node = |name: &str| Node {
            name: name.into(),
            subscription: "sub".into(),
            raw: serde_yaml::Value::Null,
        };
        let catalog = Catalog {
            nodes: ["HK 01", "hk test", "JP-2", "Z pin", "US 1"]
                .into_iter()
                .map(node)
                .collect(),
            ..Catalog::default()
        };
        let mut group = crate::strategy::Group::all_nodes("G".into(), "select".into());
        group.all_nodes = false;
        group.name_contains = vec![" HK* ".into(), "jp".into(), "  ".into()];
        group.name_excludes = vec!["*TEST*".into()];
        group.include = vec!["Z pin".into(), "missing".into(), "US 1".into()];
        group.exclude = vec!["US 1".into()];
        assert_eq!(
            resolve_group_members(&group, &catalog),
            ["Z pin", "HK 01", "JP-2"]
        );
        assert_eq!(missing_pins(&group, &catalog), ["missing"]);
    }
}
