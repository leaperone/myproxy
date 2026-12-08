use std::collections::HashSet;
use std::fs;
use std::net::IpAddr;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::log;
use crate::paths;

pub const DEFAULT_EXCLUDE: &str = r"(?i)(流量|剩余|到期|官网|重置|过期|剩余流量|套餐到期|过期时间)";

pub const DEFAULT_MIXED_PORT: u16 = 7890;

pub const STRATEGY_SCHEMA: u32 = 9;

pub const NODE_DISPLAY_SEP: &str = " · ";

/// Catalog / pin display name: `"{subscription} · {original}"`.
pub fn node_display_name(subscription: &str, original: &str) -> String {
    format!("{subscription}{NODE_DISPLAY_SEP}{original}")
}

pub fn node_display_prefix(subscription: &str) -> String {
    format!("{subscription}{NODE_DISPLAY_SEP}")
}

pub fn strip_node_display_prefix<'a>(raw: &'a str, subscription: &str) -> Option<&'a str> {
    raw.strip_prefix(&node_display_prefix(subscription))
}

pub const TELEGRAM_GROUP: &str = "Telegram";

/// Mihomo's built-in selector. Mixed/SE「全局」pins inbound to this name.
pub const GLOBAL_GROUP: &str = "GLOBAL";

/// HTTP(S) hosts Telegram's web stack uses. These never match raw MTProto.
pub const TELEGRAM_SUFFIXES: &[&str] = &[
    "telegram.org",
    "t.me",
    "telegram.me",
    "telegra.ph",
    "telegram-cdn.org",
    "telesco.pe",
];

/// Published DC ranges from https://core.telegram.org/resources/cidr.txt plus 95.161/20.
/// MTProto often uses these IPs with an empty SNI/host.
pub const TELEGRAM_CIDRS: &[&str] = &[
    "91.108.56.0/22",
    "91.108.4.0/22",
    "91.108.8.0/22",
    "91.108.16.0/22",
    "91.108.12.0/22",
    "149.154.160.0/20",
    "91.105.192.0/23",
    "91.108.20.0/22",
    "185.76.151.0/24",
    "95.161.64.0/20",
    "2001:b28:f23d::/48",
    "2001:b28:f23f::/48",
    "2001:67c:4e8::/48",
    "2001:b28:f23c::/48",
    "2a0a:f280::/32",
];

fn telegram_matchers() -> Vec<Matcher> {
    let mut matchers = vec![
        Matcher::keyword("telegram".into()),
        Matcher::app("Telegram".into()),
        Matcher::app("ru.keepcoder.telegram".into()),
    ];
    for suffix in TELEGRAM_SUFFIXES {
        matchers.push(Matcher::suffix((*suffix).into()));
    }
    for cidr in TELEGRAM_CIDRS {
        matchers.push(Matcher::cidr((*cidr).into()));
    }
    matchers
}

/// Per-inbound routing mode. Mixed and System Extension each have their own.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum InboundMode {
    #[default]
    Rule,
    Proxy,
    Global,
    Direct,
}

impl InboundMode {
    pub const ALL: [Self; 4] = [Self::Rule, Self::Proxy, Self::Global, Self::Direct];

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Rule => "rule",
            Self::Proxy => "proxy",
            Self::Global => "global",
            Self::Direct => "direct",
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::Rule => "按规则",
            Self::Proxy => "默认组",
            Self::Global => "全局",
            Self::Direct => "直连",
        }
    }

    pub fn parse(raw: &str) -> Result<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "rule" => Ok(Self::Rule),
            "proxy" => Ok(Self::Proxy),
            "global" => Ok(Self::Global),
            "direct" => Ok(Self::Direct),
            _ => anyhow::bail!("mode must be rule, proxy, global, or direct"),
        }
    }
}

/// Fallback policy after user rules. GFWList is a whole-set install, not matchers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum RoutingProfile {
    #[default]
    Allowlist,
    Gfwlist,
    Group,
    Chinadirect,
}

impl RoutingProfile {
    pub const ALL: [Self; 4] = [Self::Allowlist, Self::Gfwlist, Self::Group, Self::Chinadirect];

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Allowlist => "allowlist",
            Self::Gfwlist => "gfwlist",
            Self::Group => "group",
            Self::Chinadirect => "chinadirect",
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::Allowlist => "未命中直连",
            Self::Gfwlist => "GFWList",
            Self::Group => "未匹配走组",
            Self::Chinadirect => "国内直连",
        }
    }

    pub fn parse(raw: &str) -> Result<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "allowlist" | "direct" => Ok(Self::Allowlist),
            "gfwlist" | "gfw" => Ok(Self::Gfwlist),
            "group" => Ok(Self::Group),
            "chinadirect" | "china" | "geoip-cn" | "geoipcn" => Ok(Self::Chinadirect),
            _ => anyhow::bail!("routing must be allowlist, gfwlist, group, or chinadirect"),
        }
    }
}

fn telegram_rule_set() -> RuleSet {
    RuleSet {
        id: Uuid::new_v4().to_string(),
        name: TELEGRAM_GROUP.into(),
        via: TELEGRAM_GROUP.into(),
        dns_ipv4_only: false,
        matchers: telegram_matchers(),
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Strategy {
    #[serde(default)]
    pub schema: u32,
    #[serde(default = "default_mixed_port")]
    pub mixed_port: u16,
    pub exclude_filter: String,
    /// When true, myproxy writes debug traces to `myproxy.log` and the Settings page.
    #[serde(default)]
    pub developer_mode: bool,
    /// None follows the installed build's default until a channel is selected.
    #[serde(default)]
    pub update_channel: Option<crate::updates::UpdateChannel>,
    /// When true, compile mihomo TUN so apps need not point HTTP/SOCKS at Mixed.
    #[serde(default)]
    pub tun: bool,
    /// When true, activate MClash-style System Extension intercept (NETransparentProxyProvider).
    #[serde(default)]
    pub system_extension: bool,
    /// When true, RFC1918 destinations skip the built-in private-network bypass.
    #[serde(default)]
    pub lan_capture: bool,
    /// When true, point macOS system HTTP/HTTPS/SOCKS at Mixed while connected.
    #[serde(default)]
    pub system_proxy: bool,
    /// When true, the Mixed listener accepts LAN clients. Controller, DNS, and
    /// System Extension SOCKS listeners stay on loopback.
    #[serde(default)]
    pub mixed_lan: bool,
    /// When true, run the bundled tailscaled in userspace mode and route tailnet
    /// destinations through its loopback SOCKS5 server.
    #[serde(default)]
    pub tailscale: bool,
    /// How Mixed inbound traffic is routed. Independent of `extension_mode`.
    #[serde(default)]
    pub mixed_mode: InboundMode,
    /// How System Extension inbound traffic is routed. Independent of `mixed_mode`.
    #[serde(default)]
    pub extension_mode: InboundMode,
    /// Current member of mihomo's built-in GLOBAL selector. Restored on apply.
    #[serde(default)]
    pub global_selected: String,
    /// Register a macOS login item when running from a bundled `.app`.
    #[serde(default)]
    pub launch_at_login: bool,
    /// Do not show the main window on process start.
    #[serde(default)]
    pub silent_launch: bool,
    /// Do not construct the main window until the tray asks; hide the Dock icon.
    #[serde(default)]
    pub lite_mode: bool,
    /// Call `Supervisor::connect` during process start.
    #[serde(default)]
    pub connect_on_launch: bool,
    /// Unmatched traffic (`MATCH`). Empty and `DIRECT` are whitelist
    /// (positive list only). Any other value is a group name.
    #[serde(default)]
    pub routing_profile: RoutingProfile,
    #[serde(default)]
    pub unmatched_via: String,
    #[serde(default)]
    pub subscriptions: Vec<Subscription>,
    #[serde(default)]
    pub groups: Vec<Group>,
    #[serde(default)]
    pub rule_sets: Vec<RuleSet>,
    /// Legacy flat rules. Read on migrate, never written back.
    #[serde(default, skip_serializing)]
    pub rules: Vec<Rule>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Subscription {
    pub id: String,
    pub name: String,
    pub url: String,
}

/// Validated edit request. At least one field; every set field is trimmed and non-empty.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SubscriptionPatch {
    name: Option<String>,
    url: Option<String>,
}

impl SubscriptionPatch {
    pub fn new(name: Option<String>, url: Option<String>) -> Result<Self> {
        Self::parse(name, url)
    }

    pub fn parse(name: Option<String>, url: Option<String>) -> Result<Self> {
        let name = match name {
            None => None,
            Some(raw) => {
                let trimmed = raw.trim().to_string();
                if trimmed.is_empty() {
                    anyhow::bail!("subscription name cannot be empty");
                }
                Some(trimmed)
            }
        };
        let url = match url {
            None => None,
            Some(raw) => {
                let trimmed = raw.trim().to_string();
                if trimmed.is_empty() {
                    anyhow::bail!("subscription URL cannot be empty");
                }
                Some(trimmed)
            }
        };
        if name.is_none() && url.is_none() {
            anyhow::bail!("nothing to change: pass --name and/or --url");
        }
        Ok(Self { name, url })
    }
}

/// URL-free receipt from `update_subscription`. Safe to print, log, or serialize.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SubscriptionEdit {
    pub id: String,
    pub name: String,
    /// `Some(old)` iff the name changed, including case-only changes.
    pub renamed_from: Option<String>,
    pub url_changed: bool,
    /// Count of individual strings rewritten (sources + node refs). 0 when not renamed.
    pub refs_rewritten: usize,
}

impl SubscriptionEdit {
    pub fn changed(&self) -> bool {
        self.renamed_from.is_some() || self.url_changed
    }

    pub fn to_json(&self) -> serde_json::Value {
        serde_json::json!({
            "status": if self.changed() { "updated" } else { "unchanged" },
            "id": self.id,
            "name": self.name,
            "renamed_from": self.renamed_from,
            "url_changed": self.url_changed,
            "refs_rewritten": self.refs_rewritten,
        })
    }

    pub fn summary(&self) -> String {
        if !self.changed() {
            return format!("unchanged {} {}", self.id, self.name);
        }
        let mut detail = Vec::new();
        if let Some(old) = &self.renamed_from {
            detail.push(format!("renamed from {old}"));
            if self.refs_rewritten > 0 {
                detail.push(format!("{} references rewritten", self.refs_rewritten));
            }
        }
        if self.url_changed {
            detail.push("url changed".into());
        }
        format!(
            "updated {} {} ({}; not applied)",
            self.id,
            self.name,
            detail.join(", ")
        )
    }

    pub fn status_zh(&self) -> String {
        if !self.changed() {
            return "订阅未变更。".into();
        }
        let mut parts = Vec::new();
        if self.renamed_from.is_some() {
            if self.refs_rewritten > 0 {
                parts.push(format!(
                    "订阅已改名为 {}，已同步 {} 处引用",
                    self.name, self.refs_rewritten
                ));
            } else {
                parts.push(format!("订阅已改名为 {}", self.name));
            }
        }
        if self.url_changed {
            if parts.is_empty() {
                parts.push("订阅 URL 已更新".into());
            } else {
                parts.push("URL 已更新".into());
            }
        }
        format!("{}，尚未应用。请刷新订阅并应用。", parts.join("，"))
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Group {
    pub id: String,
    pub name: String,
    #[serde(default = "default_select")]
    pub kind: String,
    /// When true, every kept catalog node in `sources` (or all sources) is a member.
    #[serde(default)]
    pub all_nodes: bool,
    /// Subscription display names. Empty means any subscription.
    #[serde(default)]
    pub sources: Vec<String>,
    /// Case-insensitive substrings or `*` `?` wildcards, OR'd. Ignored when `all_nodes` is true.
    #[serde(default)]
    pub name_contains: Vec<String>,
    /// Case-insensitive patterns, OR'd. Drops automatic matches only; pins stay.
    #[serde(default)]
    pub name_excludes: Vec<String>,
    #[serde(default)]
    pub include: Vec<String>,
    #[serde(default)]
    pub exclude: Vec<String>,
    /// Last user-picked member for select groups. Restored after connect/reload.
    #[serde(default)]
    pub selected: String,
    /// Legacy single regex. Read on migrate, never written back.
    #[serde(default, skip_serializing)]
    pub filter: String,
}

fn default_mixed_port() -> u16 {
    DEFAULT_MIXED_PORT
}

fn default_select() -> String {
    "select".into()
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Rule {
    pub id: String,
    #[serde(default)]
    pub app: String,
    #[serde(default)]
    pub domain: String,
    #[serde(default)]
    pub suffix: String,
    #[serde(default)]
    pub keyword: String,
    pub via: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Matcher {
    pub kind: String,
    pub value: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RuleSet {
    pub id: String,
    pub name: String,
    pub via: String,
    /// When true, domain/suffix matchers use real IPv4-only DNS answers.
    #[serde(default)]
    pub dns_ipv4_only: bool,
    #[serde(default)]
    pub matchers: Vec<Matcher>,
}

impl Default for Strategy {
    fn default() -> Self {
        Self {
            schema: STRATEGY_SCHEMA,
            mixed_port: DEFAULT_MIXED_PORT,
            exclude_filter: DEFAULT_EXCLUDE.into(),
            developer_mode: false,
            update_channel: None,
            tun: false,
            system_extension: false,
            lan_capture: false,
            system_proxy: false,
            mixed_lan: false,
            tailscale: false,
            mixed_mode: InboundMode::Rule,
            extension_mode: InboundMode::Rule,
            global_selected: String::new(),
            launch_at_login: false,
            silent_launch: false,
            lite_mode: false,
            connect_on_launch: false,
            routing_profile: RoutingProfile::Allowlist,
            unmatched_via: "DIRECT".into(),
            subscriptions: Vec::new(),
            groups: vec![
                Group::all_nodes("PROXY".into(), "select".into()),
                Group::all_nodes(TELEGRAM_GROUP.into(), "select".into()),
            ],
            rule_sets: vec![telegram_rule_set()],
            rules: Vec::new(),
        }
    }
}

pub fn via_target(via: &str, strategy: &Strategy) -> String {
    let via = via.trim();
    if let Some(group) = crate::gfw::gfw_group(via) {
        return via_target(group, strategy);
    }
    match via.to_ascii_lowercase().as_str() {
        "direct" => "DIRECT".into(),
        "reject" => "REJECT".into(),
        _ => {
            if let Some(name) = via.strip_prefix("node:") {
                name.to_string()
            } else if let Some(name) = via.strip_prefix("group:") {
                resolve_group_target(name, strategy)
            } else {
                resolve_group_target(via, strategy)
            }
        }
    }
}

fn resolve_group_target(via: &str, strategy: &Strategy) -> String {
    if let Some(group) = strategy.resolve_group_reference(via) {
        return group.name.clone();
    }
    if default_group_alias(via) {
        return strategy.default_group_name().to_string();
    }
    via.to_string()
}

pub fn unmatched_target(strategy: &Strategy) -> String {
    match strategy.routing_profile {
        RoutingProfile::Allowlist | RoutingProfile::Gfwlist => "DIRECT".into(),
        RoutingProfile::Group | RoutingProfile::Chinadirect => {
            let via = strategy.unmatched_via.trim();
            if via.is_empty() || via.eq_ignore_ascii_case("direct") {
                if strategy.routing_profile == RoutingProfile::Chinadirect {
                    default_group(strategy).to_string()
                } else {
                    "DIRECT".into()
                }
            } else {
                via_target(via, strategy)
            }
        }
    }
}

pub fn unmatched_is_direct(strategy: &Strategy) -> bool {
    unmatched_target(strategy).eq_ignore_ascii_case("DIRECT")
}

pub fn default_group(strategy: &Strategy) -> &str {
    strategy.default_group_name()
}

fn default_group_alias(name: &str) -> bool {
    name.eq_ignore_ascii_case("default") || name.eq_ignore_ascii_case("proxy")
}

impl Strategy {
    pub fn load() -> Result<Self> {
        let path = paths::strategy_path()?;
        if !path.exists() {
            let strategy = Self::default();
            strategy.save()?;
            log::info("strategy", "created default strategy.json");
            return Ok(strategy);
        }
        let data = fs::read_to_string(&path).with_context(|| format!("read {}", path.display()))?;
        let mut strategy: Self = serde_json::from_str(&data).context("parse strategy.json")?;
        if strategy.migrate() {
            if let Err(err) = strategy.save() {
                log::error("strategy", format!("migrate save failed: {err:#}"));
            } else {
                log::info("strategy", "migrated strategy schema");
            }
        }
        Ok(strategy)
    }

    pub fn save(&self) -> Result<()> {
        self.validate()?;
        let path = paths::strategy_path()?;
        let data = serde_json::to_string_pretty(self)?;
        paths::atomic_write(&path, data.as_bytes())?;
        log::debug("strategy", "saved strategy.json");
        Ok(())
    }

    pub fn add_subscription(&mut self, name: String, url: String) -> &Subscription {
        self.subscriptions.push(Subscription {
            id: Uuid::new_v4().to_string(),
            name,
            url,
        });
        self.subscriptions.last().expect("just pushed")
    }

    /// Exact id first, then name via `eq_ignore_ascii_case`.
    pub fn find_subscription(&self, key: &str) -> Option<&Subscription> {
        self.subscriptions
            .iter()
            .find(|sub| sub.id == key)
            .or_else(|| {
                self.subscriptions
                    .iter()
                    .find(|sub| sub.name.eq_ignore_ascii_case(key))
            })
    }

    /// All-or-nothing. On `Err`, `self` is unchanged. Idempotent on a second identical patch.
    pub fn update_subscription(
        &mut self,
        key: &str,
        patch: SubscriptionPatch,
    ) -> Result<SubscriptionEdit> {
        let index = self
            .subscriptions
            .iter()
            .position(|sub| sub.id == key)
            .or_else(|| {
                self.subscriptions
                    .iter()
                    .position(|sub| sub.name.eq_ignore_ascii_case(key))
            })
            .with_context(|| format!("subscription not found: {key}"))?;
        let current = &self.subscriptions[index];
        let next_name = patch.name.unwrap_or_else(|| current.name.clone());
        let next_url = patch.url.unwrap_or_else(|| current.url.clone());
        validate_name("subscription", &next_name)?;
        if self
            .subscriptions
            .iter()
            .enumerate()
            .any(|(i, sub)| i != index && sub.name.eq_ignore_ascii_case(&next_name))
        {
            anyhow::bail!("duplicate subscription name: {next_name}");
        }
        let renamed = next_name != current.name;
        let url_changed = next_url != current.url;
        let id = current.id.clone();
        let old_name = current.name.clone();
        let refs_rewritten = if renamed {
            self.rewrite_subscription_refs(index, &next_name)
        } else {
            0
        };
        self.subscriptions[index].name = next_name.clone();
        self.subscriptions[index].url = next_url;
        Ok(SubscriptionEdit {
            id,
            name: next_name,
            renamed_from: renamed.then_some(old_name),
            url_changed,
            refs_rewritten,
        })
    }

    fn rewrite_subscription_refs(&mut self, index: usize, new: &str) -> usize {
        let old = self.subscriptions[index].name.clone();
        let subscriptions = self.subscriptions.clone();
        let group_names: Vec<String> = self.groups.iter().map(|g| g.name.clone()).collect();
        let mut count = 0;
        for group in &mut self.groups {
            for source in &mut group.sources {
                if source.eq_ignore_ascii_case(&old) {
                    *source = new.to_string();
                    count += 1;
                }
            }
            dedupe_ci_keep_first(&mut group.sources);

            for name in &mut group.include {
                if let Some(renamed) =
                    rewrite_owned_node_name(&subscriptions, &group_names, name, index, new)
                {
                    *name = renamed;
                    count += 1;
                }
            }
            dedupe_exact_keep_first(&mut group.include);

            for name in &mut group.exclude {
                if let Some(renamed) =
                    rewrite_owned_node_name(&subscriptions, &group_names, name, index, new)
                {
                    *name = renamed;
                    count += 1;
                }
            }
            dedupe_exact_keep_first(&mut group.exclude);

            if let Some(renamed) =
                rewrite_owned_node_name(&subscriptions, &group_names, &group.selected, index, new)
            {
                group.selected = renamed;
                count += 1;
            }
        }

        if let Some(renamed) = rewrite_owned_node_name(
            &subscriptions,
            &group_names,
            &self.global_selected,
            index,
            new,
        ) {
            self.global_selected = renamed;
            count += 1;
        }

        for set in &mut self.rule_sets {
            if let Some(renamed) =
                rewrite_target_ref(&subscriptions, &group_names, &set.via, index, new)
            {
                set.via = renamed;
                count += 1;
            }
        }
        if let Some(renamed) =
            rewrite_target_ref(&subscriptions, &group_names, &self.unmatched_via, index, new)
        {
            self.unmatched_via = renamed;
            count += 1;
        }
        count
    }

    /// Validate persisted intent without fetching subscriptions or touching the running core.
    pub fn validate(&self) -> Result<()> {
        use crate::endpoints::{
            controller_port, network_extension_socks_port, tailscale_socks_port, DNS_LISTEN_PORT,
            MAX_MIXED_PORT, MAX_TAILSCALE_MIXED_PORT,
        };
        if !(1..=MAX_MIXED_PORT).contains(&self.mixed_port) {
            anyhow::bail!("mixed port must be between 1 and {MAX_MIXED_PORT}");
        }
        if self.tailscale && self.mixed_port > MAX_TAILSCALE_MIXED_PORT {
            anyhow::bail!("Tailscale needs a mixed port no higher than {MAX_TAILSCALE_MIXED_PORT}");
        }
        if self.tun && self.system_extension {
            anyhow::bail!("TUN and System Extension cannot both be enabled");
        }
        if self.tun || self.system_extension {
            let dns = DNS_LISTEN_PORT;
            if self.mixed_port == dns
                || controller_port(self.mixed_port) == dns
                || (self.system_extension && network_extension_socks_port(self.mixed_port) == dns)
                || (self.tailscale && tailscale_socks_port(self.mixed_port) == dns)
            {
                anyhow::bail!(
                    "mixed/controller/System Extension/Tailscale listener conflicts with DNS port {dns}"
                );
            }
        }
        regex::Regex::new(&self.exclude_filter).context("invalid exclude_filter regex")?;
        let mut names = HashSet::new();
        let mut ids = HashSet::new();
        for group in &self.groups {
            validate_name("group", &group.name)?;
            if reserved_proxy_name(&group.name)
                || ["group:", "node:", "gfw:", "gfwlist:"]
                    .iter()
                    .any(|prefix| group.name.to_ascii_lowercase().starts_with(prefix))
            {
                anyhow::bail!("reserved group name: {}", group.name);
            }
            if !names.insert(group.name.to_ascii_lowercase()) {
                anyhow::bail!("duplicate group name: {}", group.name);
            }
            if group.id.is_empty() || !ids.insert(&group.id) {
                anyhow::bail!("duplicate or empty group id: {}", group.name);
            }
            Group::parse_kind(&group.kind).with_context(|| format!("group {}", group.name))?;
        }
        names.clear();
        ids.clear();
        for subscription in &self.subscriptions {
            validate_name("subscription", &subscription.name)?;
            if !names.insert(subscription.name.to_ascii_lowercase()) {
                anyhow::bail!("duplicate subscription name: {}", subscription.name);
            }
            if subscription.id.is_empty() || !ids.insert(&subscription.id) {
                anyhow::bail!("duplicate or empty subscription id: {}", subscription.name);
            }
            if subscription.url.trim().is_empty() {
                anyhow::bail!("subscription {} has an empty URL", subscription.name);
            }
        }
        names.clear();
        ids.clear();
        for set in &self.rule_sets {
            validate_name("rule", &set.name)?;
            if !names.insert(set.name.to_ascii_lowercase()) {
                anyhow::bail!(
                    "duplicate rule name: {}; edit the existing rule instead",
                    set.name
                );
            }
            if set.id.is_empty() || !ids.insert(&set.id) {
                anyhow::bail!("duplicate or empty rule id: {}", set.name);
            }
            if set.matchers.is_empty() {
                anyhow::bail!("rule {} needs at least one matcher", set.name);
            }
            if set.dns_ipv4_only
                && !set
                    .matchers
                    .iter()
                    .any(|matcher| matches!(matcher.kind.as_str(), "domain" | "suffix"))
            {
                anyhow::bail!(
                    "rule {}: DNS IPv4-only requires a domain or suffix matcher",
                    set.name
                );
            }
            if set.dns_ipv4_only && !set.via.eq_ignore_ascii_case("DIRECT") {
                anyhow::bail!(
                    "rule {}: DNS IPv4-only is available only for DIRECT rules",
                    set.name
                );
            }
            self.validate_target(&set.via, None)
                .with_context(|| format!("rule {} target", set.name))?;
            for matcher in &set.matchers {
                matcher
                    .validate()
                    .with_context(|| format!("rule {}", set.name))?;
                if crate::gfw::gfw_group(&set.via).is_some() && matcher.kind == "cidr" {
                    anyhow::bail!(
                        "rule {}: gfw targets cannot evaluate a CIDR against a domain list",
                        set.name
                    );
                }
            }
        }
        if matches!(
            self.routing_profile,
            RoutingProfile::Group | RoutingProfile::Chinadirect
        ) {
            self.validate_target(&self.unmatched_via, None)
                .context("unmatched target")?;
        }
        if !self.global_selected.is_empty() {
            validate_name("GLOBAL selection", &self.global_selected)?;
        }
        if self.groups.is_empty()
            && (self.mixed_mode == InboundMode::Proxy
                || (self.system_extension && self.extension_mode == InboundMode::Proxy)
                || self.routing_profile == RoutingProfile::Gfwlist
                || self.routing_profile == RoutingProfile::Chinadirect)
        {
            anyhow::bail!("the selected inbound/routing mode requires a proxy group");
        }
        Ok(())
    }

    pub(crate) fn validate_target(
        &self,
        raw: &str,
        has_node: Option<&dyn Fn(&str) -> bool>,
    ) -> Result<()> {
        validate_name("target", raw)?;
        let gfw = crate::gfw::gfw_group(raw);
        let target = gfw.unwrap_or(raw);
        let explicit_group = target.strip_prefix("group:");
        let explicit_node = target.strip_prefix("node:");
        if gfw.is_some() && explicit_node.is_some() {
            anyhow::bail!("gfw target must name a group");
        }
        let target = explicit_group.or(explicit_node).unwrap_or(target);
        if target.is_empty() {
            anyhow::bail!("target name cannot be empty");
        }
        if explicit_node.is_none() {
            let group = self.resolve_group_reference(target);
            if group.is_some() {
                return Ok(());
            }
            if gfw.is_some() || explicit_group.is_some() {
                anyhow::bail!("group does not exist: {target}");
            }
            if target.eq_ignore_ascii_case("DIRECT") || target.eq_ignore_ascii_case("REJECT") {
                return Ok(());
            }
        }
        if let Some(has_node) = has_node {
            if !has_node(target) {
                anyhow::bail!("target does not exist: {target}");
            }
        } else if target.eq_ignore_ascii_case(GLOBAL_GROUP) || target.ends_with(':') {
            anyhow::bail!("invalid target: {target}");
        }
        Ok(())
    }

    fn resolve_group_reference(&self, name: &str) -> Option<&Group> {
        self.groups
            .iter()
            .find(|group| group.name.eq_ignore_ascii_case(name))
            .or_else(|| {
                if default_group_alias(name) {
                    self.default_group()
                } else {
                    None
                }
            })
    }

    fn references_group(&self, raw: &str, id: &str) -> bool {
        if raw.starts_with("node:") {
            return false;
        }
        let name = crate::gfw::gfw_group(raw).unwrap_or(raw);
        let name = name.strip_prefix("group:").unwrap_or(name);
        self.resolve_group_reference(name)
            .is_some_and(|group| group.id == id)
    }

    pub fn remove_subscription(&mut self, id_or_name: &str) -> bool {
        let before = self.subscriptions.len();
        self.subscriptions
            .retain(|s| s.id != id_or_name && s.name != id_or_name);
        self.subscriptions.len() != before
    }

    pub fn add_group(&mut self, group: Group) -> &Group {
        self.groups.push(group);
        self.groups.last().expect("just pushed")
    }

    fn migrate(&mut self) -> bool {
        if self.schema >= STRATEGY_SCHEMA {
            if self.rules.is_empty() {
                return false;
            }
            self.fold_legacy_rules();
            return true;
        }
        if self.schema < 2 {
            for group in &mut self.groups {
                group.migrate_legacy();
            }
        }
        if self.schema < 3 {
            self.fold_legacy_rules();
        }
        if self.schema < 5 {
            self.ensure_telegram_routing();
        }
        if self.schema < 7 {
            self.migrate_routing_profile();
        }
        if self.schema < 8 {
            // `dns_ipv4_only` defaults to false through serde. Bump the schema
            // so older writers do not silently round-trip the new option.
        }
        if self.schema < 9 {
            // `tailscale` defaults to false through serde, as above.
        }
        self.schema = STRATEGY_SCHEMA;
        true
    }

    fn migrate_routing_profile(&mut self) {
        let via = self.unmatched_via.trim();
        self.routing_profile = if via.is_empty() || via.eq_ignore_ascii_case("direct") {
            RoutingProfile::Allowlist
        } else {
            RoutingProfile::Group
        };
    }

    pub fn set_routing_profile(&mut self, profile: RoutingProfile) {
        self.routing_profile = profile;
        if matches!(
            profile,
            RoutingProfile::Group | RoutingProfile::Chinadirect
        ) {
            let via = self.unmatched_via.trim();
            if via.is_empty() || via.eq_ignore_ascii_case("direct") {
                self.unmatched_via = self.default_group_name().to_string();
            }
        }
    }

    pub fn uses_global(&self) -> bool {
        self.mixed_mode == InboundMode::Global || self.extension_mode == InboundMode::Global
    }

    /// Zero-allocation check for whether this saved/edited strategy differs
    /// from an applied runtime strategy, treating empty `global_selected` and
    /// empty per-group `selected` as matching any observed runtime pick.
    pub fn differs_from_applied(&self, applied: &Self) -> bool {
        let Self {
            schema,
            mixed_port,
            exclude_filter,
            developer_mode,
            update_channel,
            tun,
            system_extension,
            lan_capture,
            system_proxy,
            mixed_lan,
            tailscale,
            mixed_mode,
            extension_mode,
            global_selected,
            launch_at_login,
            silent_launch,
            lite_mode,
            connect_on_launch,
            routing_profile,
            unmatched_via,
            subscriptions,
            groups,
            rule_sets,
            rules,
        } = self;

        if schema != &applied.schema
            || mixed_port != &applied.mixed_port
            || exclude_filter != &applied.exclude_filter
            || developer_mode != &applied.developer_mode
            || tun != &applied.tun
            || system_extension != &applied.system_extension
            || lan_capture != &applied.lan_capture
            || system_proxy != &applied.system_proxy
            || mixed_lan != &applied.mixed_lan
            || tailscale != &applied.tailscale
            || mixed_mode != &applied.mixed_mode
            || extension_mode != &applied.extension_mode
            || (!global_selected.is_empty() && global_selected != &applied.global_selected)
            || routing_profile != &applied.routing_profile
            || unmatched_via != &applied.unmatched_via
            || subscriptions != &applied.subscriptions
            || rule_sets != &applied.rule_sets
            || rules != &applied.rules
            || groups.len() != applied.groups.len()
        {
            return true;
        }
        let _ = (
            update_channel,
            launch_at_login,
            silent_launch,
            lite_mode,
            connect_on_launch,
        );

        groups.iter().zip(&applied.groups).any(|(a, b)| {
            let Group {
                id,
                name,
                kind,
                sources,
                all_nodes,
                name_contains,
                name_excludes,
                include,
                exclude,
                selected,
                filter,
            } = a;
            id != &b.id
                || name != &b.name
                || kind != &b.kind
                || sources != &b.sources
                || all_nodes != &b.all_nodes
                || name_contains != &b.name_contains
                || name_excludes != &b.name_excludes
                || include != &b.include
                || exclude != &b.exclude
                || (!selected.is_empty() && selected != &b.selected)
                || filter != &b.filter
        })
    }

    /// Empty GLOBAL pick becomes the default group so「全局」is not silently DIRECT.
    pub fn ensure_global_selected(&mut self) -> bool {
        if !self.global_selected.trim().is_empty() {
            return false;
        }
        self.global_selected = self.default_group_name().to_string();
        true
    }

    pub fn set_global_selected(&mut self, node: String) -> bool {
        let next = node.trim();
        if next.is_empty() {
            return false;
        }
        if self.global_selected == next {
            return true;
        }
        self.global_selected = next.to_string();
        true
    }

    fn default_group(&self) -> Option<&Group> {
        self.groups
            .iter()
            .find(|group| group.name == "PROXY" || group.name.eq_ignore_ascii_case("default"))
            .or_else(|| self.groups.first())
    }

    pub fn default_group_name(&self) -> &str {
        self.default_group().map_or("DIRECT", |group| group.name.as_str())
    }

    fn ensure_telegram_routing(&mut self) -> bool {
        let mut changed = false;
        if !self.groups.iter().any(|g| g.name == TELEGRAM_GROUP) {
            let mut group = Group::all_nodes(TELEGRAM_GROUP.into(), "select".into());
            if let Some(base) = self.default_group() {
                group.sources = base.sources.clone();
            }
            self.groups.push(group);
            changed = true;
        }
        let index = self.rule_sets.iter().position(|s| {
            s.name.eq_ignore_ascii_case(TELEGRAM_GROUP)
                || s.matchers.iter().any(|m| {
                    m.kind == "app"
                        && (m.value.eq_ignore_ascii_case("Telegram")
                            || m.value == "ru.keepcoder.telegram")
                })
        });
        if let Some(index) = index {
            let set = &mut self.rule_sets[index];
            let keep_via = set.via.eq_ignore_ascii_case("direct")
                || set.via.eq_ignore_ascii_case("reject")
                || set.via == TELEGRAM_GROUP
                || crate::gfw::gfw_group(&set.via).is_some();
            if !keep_via {
                set.via = TELEGRAM_GROUP.into();
                changed = true;
            }
            for matcher in telegram_matchers() {
                if !set.matchers.iter().any(|m| m.same_as(&matcher)) {
                    set.matchers.push(matcher);
                    changed = true;
                }
            }
        } else {
            self.rule_sets.push(telegram_rule_set());
            changed = true;
        }
        changed
    }

    fn fold_legacy_rules(&mut self) {
        if self.rule_sets.is_empty() {
            self.rule_sets = self.rules.drain(..).map(RuleSet::from_legacy).collect();
        } else {
            self.rules.clear();
        }
    }

    pub fn group_mut(&mut self, name: &str) -> Option<&mut Group> {
        self.groups
            .iter_mut()
            .find(|g| g.name == name || g.id == name)
    }

    pub fn remove_group(&mut self, name: &str) -> bool {
        self.remove_group_checked(name).is_ok()
    }

    pub fn remove_group_checked(&mut self, name: &str) -> Result<()> {
        let group = self
            .groups
            .iter()
            .find(|group| group.name == name || group.id == name)
            .with_context(|| format!("group not found: {name}"))?;
        let mut refs = Vec::new();
        for set in &self.rule_sets {
            if self.references_group(&set.via, &group.id) {
                refs.push(format!("rule {}", set.name));
            }
        }
        if self.references_group(&self.unmatched_via, &group.id) {
            refs.push("unmatched_via".into());
        }
        if self.references_group(&self.global_selected, &group.id) {
            refs.push("GLOBAL".into());
        }
        if group.name == self.default_group_name()
            && (self.mixed_mode == InboundMode::Proxy
                || (self.system_extension && self.extension_mode == InboundMode::Proxy)
                || self.routing_profile == RoutingProfile::Gfwlist)
        {
            refs.push("default inbound/routing group".into());
        }
        if !refs.is_empty() {
            anyhow::bail!(
                "group {} is still referenced by {}; change those targets first",
                group.name,
                refs.join(", ")
            );
        }
        let id = group.id.clone();
        self.groups.retain(|group| group.id != id);
        Ok(())
    }

    pub fn update_group(&mut self, id: &str, mut next: Group) -> Result<()> {
        let index = self
            .groups
            .iter()
            .position(|group| group.id == id)
            .context("节点组已不存在")?;
        let renamed = self.groups[index].name != next.name;
        if renamed {
            let mut candidate = self.clone();
            candidate.groups[index].name = next.name.clone();
            let previous_default = self
                .groups
                .iter()
                .find(|group| group.name == self.default_group_name());
            let next_default = candidate
                .groups
                .iter()
                .find(|group| group.name == candidate.default_group_name());
            if previous_default.map(|group| &group.id) != next_default.map(|group| &group.id)
                && (self.mixed_mode == InboundMode::Proxy
                    || (self.system_extension && self.extension_mode == InboundMode::Proxy)
                    || self.routing_profile == RoutingProfile::Gfwlist)
            {
                anyhow::bail!("改名会改变正在使用的默认节点组；请先调整入口模式或分流预设");
            }
            // Resolve aliases before replacement, while the old default group still exists.
            let refs: Vec<bool> = self
                .rule_sets
                .iter()
                .map(|set| self.references_group(&set.via, id))
                .collect();
            let fallback = self.references_group(&self.unmatched_via, id);
            let global = self.references_group(&self.global_selected, id);
            for (set, referenced) in self.rule_sets.iter_mut().zip(refs) {
                if referenced {
                    rename_target(&mut set.via, &next.name);
                }
            }
            if fallback {
                rename_target(&mut self.unmatched_via, &next.name);
            }
            if global {
                rename_target(&mut self.global_selected, &next.name);
            }
        }
        next.id = self.groups[index].id.clone();
        if next.selected.trim().is_empty() {
            next.selected = self.groups[index].selected.clone();
        }
        self.groups[index] = next;
        Ok(())
    }

    pub fn set_group_selected(&mut self, id: &str, node: String) -> bool {
        let Some(group) = self.groups.iter_mut().find(|g| g.id == id || g.name == id) else {
            return false;
        };
        if group.kind != "select" {
            return false;
        }
        group.selected = node;
        true
    }

    pub fn add_rule_set(&mut self, set: RuleSet) -> &RuleSet {
        self.rule_sets.push(set);
        self.rule_sets.last().expect("just pushed")
    }

    pub fn add_matcher(&mut self, name: String, matcher: Matcher, via: String) -> Result<&RuleSet> {
        if self
            .rule_sets
            .iter()
            .any(|set| set.name.eq_ignore_ascii_case(&name))
        {
            anyhow::bail!("duplicate rule name: {name}; edit the existing rule instead");
        }
        matcher.validate()?;
        Ok(self.add_rule_set(RuleSet {
            id: Uuid::new_v4().to_string(),
            name,
            via,
            dns_ipv4_only: false,
            matchers: vec![matcher],
        }))
    }

    pub fn update_rule_set(&mut self, id: &str, mut next: RuleSet) -> bool {
        let Some(set) = self.rule_sets.iter_mut().find(|s| s.id == id) else {
            return false;
        };
        next.id = set.id.clone();
        *set = next;
        true
    }

    pub fn set_rule_via(&mut self, id: &str, via: String) -> bool {
        let via = via.trim().to_string();
        if via.is_empty() {
            return false;
        }
        let Some(set) = self.rule_sets.iter_mut().find(|s| s.id == id) else {
            return false;
        };
        set.via = via;
        true
    }

    pub fn move_rule(&mut self, id: &str, delta: i32) -> bool {
        let Some(from) = self.rule_sets.iter().position(|s| s.id == id) else {
            return false;
        };
        let to = from as i32 + delta;
        if to < 0 || to >= self.rule_sets.len() as i32 {
            return false;
        }
        let item = self.rule_sets.remove(from);
        self.rule_sets.insert(to as usize, item);
        true
    }

    pub fn remove_rule(&mut self, id: &str) -> bool {
        let before = self.rule_sets.len();
        self.rule_sets.retain(|s| s.id != id && s.name != id);
        self.rule_sets.len() != before
    }
}

impl Group {
    pub fn all_nodes(name: String, kind: String) -> Self {
        Self {
            id: Uuid::new_v4().to_string(),
            name,
            kind,
            all_nodes: true,
            sources: Vec::new(),
            name_contains: Vec::new(),
            name_excludes: Vec::new(),
            include: Vec::new(),
            exclude: Vec::new(),
            selected: String::new(),
            filter: String::new(),
        }
    }

    pub fn matching(
        name: String,
        kind: String,
        sources: Vec<String>,
        name_contains: Vec<String>,
    ) -> Self {
        Self {
            id: Uuid::new_v4().to_string(),
            name,
            kind,
            all_nodes: false,
            sources,
            name_contains,
            name_excludes: Vec::new(),
            include: Vec::new(),
            exclude: Vec::new(),
            selected: String::new(),
            filter: String::new(),
        }
    }

    pub fn kind_label(&self) -> &'static str {
        match self.kind.as_str() {
            "fallback" => "自动切换",
            "url-test" => "延迟最低",
            _ => "手动选择",
        }
    }

    pub fn kind_setting_label(&self) -> &'static str {
        match self.kind.as_str() {
            "fallback" => "自动切换（不可用则下一个）",
            "url-test" => "延迟最低",
            _ => "手动选择",
        }
    }

    pub fn parse_kind(kind: &str) -> Result<String> {
        match kind.trim() {
            "select" | "fallback" | "url-test" => Ok(kind.trim().to_string()),
            _ => anyhow::bail!("kind must be select, fallback, or url-test"),
        }
    }

    pub fn policy_label(&self) -> String {
        let mut parts = Vec::new();
        if self.all_nodes {
            if self.sources.is_empty() {
                parts.push("全部已导入节点".into());
            } else {
                parts.push(format!("全部 · {}", self.sources.join(" / ")));
            }
        } else {
            if !self.sources.is_empty() {
                parts.push(format!("来源 {}", self.sources.join(" / ")));
            }
            if !self.name_contains.is_empty() {
                parts.push(format!("名称含 {}", self.name_contains.join(" / ")));
            }
            if self.name_contains.is_empty() {
                parts.push("无自动匹配（仅钉住；来源只限定范围）".into());
            }
        }
        if !self.name_excludes.is_empty() {
            parts.push(format!("名称不含 {}", self.name_excludes.join(" / ")));
        }
        if !self.include.is_empty() {
            parts.push(format!("钉住 {}", self.include.len()));
        }
        if !self.exclude.is_empty() {
            parts.push(format!("排除 {}", self.exclude.len()));
        }
        parts.join(" · ")
    }

    fn migrate_legacy(&mut self) {
        if !self.filter.trim().is_empty() {
            self.all_nodes = false;
            if self.name_contains.is_empty() {
                self.name_contains = split_legacy_filter(&self.filter);
            }
        } else if self.name_contains.is_empty()
            && self.sources.is_empty()
            && self.include.is_empty()
        {
            self.all_nodes = true;
        }
        self.filter.clear();
    }
}

fn validate_name(kind: &str, name: &str) -> Result<()> {
    if name.trim().is_empty()
        || name != name.trim()
        || name.chars().any(|ch| ch == ',' || ch.is_control())
    {
        anyhow::bail!("invalid {kind} name/value: use non-empty text without surrounding whitespace, commas or control characters");
    }
    Ok(())
}

fn node_owner_index(subscriptions: &[Subscription], raw: &str) -> Option<usize> {
    subscriptions
        .iter()
        .enumerate()
        .filter(|(_, sub)| {
            strip_node_display_prefix(raw, &sub.name).is_some()
        })
        .max_by_key(|(_, sub)| sub.name.len())
        .map(|(index, _)| index)
}

fn group_name_resolves(group_names: &[String], name: &str) -> bool {
    group_names
        .iter()
        .any(|group| group.eq_ignore_ascii_case(name))
        || ((name.eq_ignore_ascii_case("default") || name.eq_ignore_ascii_case("proxy"))
            && group_names.iter().any(|group| {
                group == "PROXY" || group.eq_ignore_ascii_case("default")
            }))
}

fn rewrite_owned_node_name(
    subscriptions: &[Subscription],
    group_names: &[String],
    raw: &str,
    index: usize,
    new: &str,
) -> Option<String> {
    if raw.is_empty() || group_name_resolves(group_names, raw) {
        return None;
    }
    if node_owner_index(subscriptions, raw)? != index {
        return None;
    }
    let old = &subscriptions[index].name;
    let rest = strip_node_display_prefix(raw, old)?;
    Some(node_display_name(new, rest))
}

fn rewrite_target_ref(
    subscriptions: &[Subscription],
    group_names: &[String],
    raw: &str,
    index: usize,
    new: &str,
) -> Option<String> {
    if crate::gfw::gfw_group(raw).is_some() || raw.starts_with("group:") {
        return None;
    }
    if let Some(node) = raw.strip_prefix("node:") {
        return rewrite_owned_node_name(subscriptions, group_names, node, index, new)
            .map(|renamed| format!("node:{renamed}"));
    }
    if raw.eq_ignore_ascii_case("DIRECT") || raw.eq_ignore_ascii_case("REJECT") {
        return None;
    }
    if group_name_resolves(group_names, raw) {
        return None;
    }
    rewrite_owned_node_name(subscriptions, group_names, raw, index, new)
}

fn dedupe_ci_keep_first(items: &mut Vec<String>) {
    let mut seen = HashSet::new();
    items.retain(|item| seen.insert(item.to_ascii_lowercase()));
}

fn dedupe_exact_keep_first(items: &mut Vec<String>) {
    let mut seen = HashSet::new();
    items.retain(|item| seen.insert(item.clone()));
}

pub(crate) fn reserved_proxy_name(name: &str) -> bool {
    matches!(
        name.to_ascii_uppercase().as_str(),
        "DIRECT" | "REJECT" | "GLOBAL" | "REJECT-DROP" | "PASS" | "COMPATIBLE"
    ) || name.eq_ignore_ascii_case(crate::tailscale::PROXY_NAME)
}

fn rename_target(target: &mut String, name: &str) {
    if crate::gfw::gfw_group(target).is_some() {
        let prefix = target
            .split_once(':')
            .map(|(prefix, _)| prefix)
            .unwrap_or("gfw");
        *target = format!("{prefix}:{name}");
    } else if target.starts_with("group:") {
        *target = format!("group:{name}");
    } else {
        *target = name.to_string();
    }
}

pub fn parse_list(raw: &str) -> Vec<String> {
    raw.split([',', '，', '/', '|'])
        .map(|part| part.trim().to_string())
        .filter(|part| !part.is_empty())
        .collect()
}

pub fn parse_matcher_list(raw: &str) -> Vec<String> {
    raw.split([',', '，', '|', '\n'])
        .map(|part| part.trim().to_string())
        .filter(|part| !part.is_empty())
        .collect()
}

fn validate_cidr(raw: &str) -> Result<()> {
    let (ip, prefix) = raw
        .trim()
        .split_once('/')
        .with_context(|| format!("invalid CIDR: {raw}"))?;
    let ip: IpAddr = ip
        .parse()
        .with_context(|| format!("invalid CIDR address: {raw}"))?;
    let prefix: u8 = prefix
        .parse()
        .with_context(|| format!("invalid CIDR prefix: {raw}"))?;
    let max = if ip.is_ipv4() { 32 } else { 128 };
    if prefix > max {
        anyhow::bail!("CIDR prefix out of range: {raw}");
    }
    Ok(())
}

pub fn join_list(parts: &[String]) -> String {
    parts.join(", ")
}

fn split_legacy_filter(raw: &str) -> Vec<String> {
    let trimmed = raw
        .trim()
        .trim_start_matches("(?i)")
        .trim_start_matches("(?-i)");
    trimmed
        .split('|')
        .map(|part| {
            part.trim()
                .trim_start_matches("(?i)")
                .trim_matches(|c: char| c == '(' || c == ')')
                .trim()
                .to_string()
        })
        .filter(|part| !part.is_empty() && part != "?i")
        .collect()
}

impl Rule {
    pub fn new_app(app: String, via: String) -> Self {
        Self {
            id: Uuid::new_v4().to_string(),
            app,
            domain: String::new(),
            suffix: String::new(),
            keyword: String::new(),
            via,
        }
    }

    pub fn new_domain(domain: String, via: String) -> Self {
        Self {
            id: Uuid::new_v4().to_string(),
            app: String::new(),
            domain,
            suffix: String::new(),
            keyword: String::new(),
            via,
        }
    }

    pub fn new_suffix(suffix: String, via: String) -> Self {
        Self {
            id: Uuid::new_v4().to_string(),
            app: String::new(),
            domain: String::new(),
            suffix,
            keyword: String::new(),
            via,
        }
    }

    pub fn new_keyword(keyword: String, via: String) -> Self {
        Self {
            id: Uuid::new_v4().to_string(),
            app: String::new(),
            domain: String::new(),
            suffix: String::new(),
            keyword,
            via,
        }
    }

    pub fn kind_label(&self) -> &'static str {
        if !self.app.is_empty() {
            "进程"
        } else if !self.keyword.is_empty() {
            "关键字"
        } else if !self.domain.is_empty() {
            "域名"
        } else if !self.suffix.is_empty() {
            "后缀"
        } else {
            "—"
        }
    }

    pub fn match_value(&self) -> &str {
        if !self.app.is_empty() {
            &self.app
        } else if !self.keyword.is_empty() {
            &self.keyword
        } else if !self.domain.is_empty() {
            &self.domain
        } else {
            self.suffix.trim_start_matches('.')
        }
    }

    pub fn match_label(&self) -> String {
        if !self.app.is_empty() {
            format!("app:{}", self.app)
        } else if !self.keyword.is_empty() {
            format!("keyword:{}", self.keyword)
        } else if !self.domain.is_empty() {
            format!("domain:{}", self.domain)
        } else if !self.suffix.is_empty() {
            format!("*.{}", self.suffix.trim_start_matches('.'))
        } else {
            "any".into()
        }
    }

    pub fn matches_query(&self, query: &str) -> bool {
        let q = query.trim();
        if q.is_empty() {
            return true;
        }
        let lower = q.to_lowercase();
        self.kind_label().contains(q)
            || self.match_value().to_lowercase().contains(&lower)
            || self.via.to_lowercase().contains(&lower)
            || self.match_label().to_lowercase().contains(&lower)
    }
}

impl Matcher {
    pub fn validate(&self) -> Result<()> {
        validate_name("matcher", &self.value)?;
        match self.kind.as_str() {
            "cidr" => validate_cidr(&self.value),
            "app" | "domain" | "suffix" | "keyword" => Ok(()),
            _ => anyhow::bail!("unsupported matcher kind: {}", self.kind),
        }
    }

    pub fn app(value: String) -> Self {
        Self {
            kind: "app".into(),
            value,
        }
    }

    pub fn domain(value: String) -> Self {
        Self {
            kind: "domain".into(),
            value,
        }
    }

    pub fn suffix(value: String) -> Self {
        Self {
            kind: "suffix".into(),
            value: value
                .trim()
                .trim_start_matches("*.")
                .trim_start_matches('.')
                .to_string(),
        }
    }

    pub fn keyword(value: String) -> Self {
        Self {
            kind: "keyword".into(),
            value,
        }
    }

    pub fn cidr(value: String) -> Self {
        Self {
            kind: "cidr".into(),
            value: value.trim().to_string(),
        }
    }

    pub fn from_rule(rule: &Rule) -> Self {
        if !rule.app.is_empty() {
            Self::app(rule.app.clone())
        } else if !rule.keyword.is_empty() {
            Self::keyword(rule.keyword.clone())
        } else if !rule.domain.is_empty() {
            Self::domain(rule.domain.clone())
        } else {
            Self::suffix(rule.suffix.clone())
        }
    }

    pub fn same_as(&self, other: &Self) -> bool {
        self.kind == other.kind && self.value.eq_ignore_ascii_case(&other.value)
    }

    pub fn kind_label(&self) -> &'static str {
        match self.kind.as_str() {
            "app" => "进程",
            "keyword" => "关键字",
            "domain" => "域名",
            "suffix" => "后缀",
            "cidr" => "网段",
            _ => "—",
        }
    }

    pub fn display_value(&self) -> String {
        if self.kind == "suffix" {
            format!("*.{}", self.value.trim_start_matches('.'))
        } else {
            self.value.clone()
        }
    }
}

impl RuleSet {
    pub fn from_legacy(rule: Rule) -> Self {
        let name = rule.match_value().to_string();
        let matcher = Matcher::from_rule(&rule);
        Self {
            id: rule.id,
            name,
            via: rule.via,
            dns_ipv4_only: false,
            matchers: vec![matcher],
        }
    }

    pub fn matches_query(&self, query: &str) -> bool {
        let q = query.trim();
        if q.is_empty() {
            return true;
        }
        let lower = q.to_lowercase();
        self.name.to_lowercase().contains(&lower)
            || self.via.to_lowercase().contains(&lower)
            || self.matchers.iter().any(|m| {
                m.kind_label().contains(q)
                    || m.value.to_lowercase().contains(&lower)
                    || m.display_value().to_lowercase().contains(&lower)
            })
    }
}

pub fn load_from(path: &Path) -> Result<Strategy> {
    let data = fs::read_to_string(path)?;
    let mut strategy: Strategy = serde_json::from_str(&data)?;
    strategy.migrate();
    Ok(strategy)
}

/// Pretty-print `strategy` to `path`. Does not touch the live strategy file.
pub fn export_to(strategy: &Strategy, path: &Path) -> Result<()> {
    strategy.validate().context("invalid strategy")?;
    if let Some(parent) = path.parent().filter(|dir| !dir.as_os_str().is_empty()) {
        fs::create_dir_all(parent).with_context(|| format!("create {}", parent.display()))?;
    }
    let data = serde_json::to_string_pretty(strategy)?;
    paths::atomic_write(path, data.as_bytes())
        .with_context(|| format!("write {}", path.display()))?;
    log::info(
        "strategy",
        format!("exported strategy to {}", path.display()),
    );
    Ok(())
}

/// Parse, migrate, and validate a strategy file without writing the live copy.
pub fn parse_import(path: &Path) -> Result<Strategy> {
    let data = fs::read_to_string(path).with_context(|| format!("read {}", path.display()))?;
    if data.trim().is_empty() {
        anyhow::bail!("strategy file is empty");
    }
    let value: serde_json::Value = serde_json::from_str(&data).context("parse strategy JSON")?;
    if !value.is_object() {
        anyhow::bail!("strategy file must be a JSON object");
    }
    let mut strategy: Strategy = serde_json::from_value(value).context("decode strategy JSON")?;
    strategy.migrate();
    strategy.validate().context("invalid strategy")?;
    Ok(strategy)
}

#[derive(Debug, Clone)]
pub struct ImportOutcome {
    pub strategy: Strategy,
    pub backup: Option<PathBuf>,
}

pub fn import_from(path: &Path) -> Result<ImportOutcome> {
    import_strategy(parse_import(path)?)
}

/// Replace the live `strategy.json` after writing `strategy.json.bak-import-*`.
pub fn import_strategy(strategy: Strategy) -> Result<ImportOutcome> {
    let current = paths::strategy_path()?;
    let backup = backup_strategy_at(&current)?;
    strategy.save()?;
    log::info(
        "strategy",
        format!(
            "imported strategy subscriptions={} groups={} rules={}",
            strategy.subscriptions.len(),
            strategy.groups.len(),
            strategy.rule_sets.len()
        ),
    );
    Ok(ImportOutcome { strategy, backup })
}

pub fn default_export_name() -> String {
    format!("myproxy-strategy-{}.json", local_date_stamp())
}

pub fn default_export_path() -> Result<PathBuf> {
    let dir = dirs::download_dir()
        .or_else(|| dirs::home_dir().map(|home| home.join("Downloads")))
        .context("no Downloads directory")?;
    Ok(dir.join(default_export_name()))
}

fn backup_strategy_at(current: &Path) -> Result<Option<PathBuf>> {
    if !current.exists() {
        return Ok(None);
    }
    let backup = import_backup_path(current);
    fs::copy(current, &backup).with_context(|| format!("backup {}", current.display()))?;
    log::info("strategy", format!("import backup {}", backup.display()));
    Ok(Some(backup))
}

fn import_backup_path(current: &Path) -> PathBuf {
    let stamp = local_datetime_stamp();
    let candidate = current.with_file_name(format!("strategy.json.bak-import-{stamp}"));
    if !candidate.exists() {
        return candidate;
    }
    current.with_file_name(format!(
        "strategy.json.bak-import-{stamp}-{}",
        &Uuid::new_v4().simple().to_string()[..6]
    ))
}

fn local_date_stamp() -> String {
    let tm = local_now();
    format!(
        "{:04}-{:02}-{:02}",
        tm.tm_year + 1900,
        tm.tm_mon + 1,
        tm.tm_mday
    )
}

fn local_datetime_stamp() -> String {
    let tm = local_now();
    format!(
        "{:04}{:02}{:02}-{:02}{:02}{:02}",
        tm.tm_year + 1900,
        tm.tm_mon + 1,
        tm.tm_mday,
        tm.tm_hour,
        tm.tm_min,
        tm.tm_sec
    )
}

fn local_now() -> libc::tm {
    unsafe {
        let now = libc::time(std::ptr::null_mut());
        let mut tm = std::mem::zeroed::<libc::tm>();
        libc::localtime_r(&now, &mut tm);
        tm
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn missing_inbound_modes_default_to_rule() {
        let json = r#"{
            "schema": 5,
            "exclude_filter": "",
            "subscriptions": [],
            "groups": [],
            "rule_sets": []
        }"#;
        let mut strategy: Strategy = serde_json::from_str(json).expect("parse schema 5");
        assert_eq!(strategy.mixed_mode, InboundMode::Rule);
        assert_eq!(strategy.extension_mode, InboundMode::Rule);
        assert!(!strategy.mixed_lan);
        assert!(strategy.migrate());
        assert_eq!(strategy.schema, STRATEGY_SCHEMA);
        assert_eq!(strategy.mixed_mode, InboundMode::Rule);
        assert_eq!(strategy.extension_mode, InboundMode::Rule);
        assert_eq!(strategy.routing_profile, RoutingProfile::Allowlist);
        assert_eq!(strategy.routing_profile.label(), "未命中直连");
    }

    #[test]
    fn missing_routing_profile_defaults_to_allowlist() {
        let json = r#"{
            "schema": 6,
            "exclude_filter": "",
            "subscriptions": [],
            "groups": [],
            "rule_sets": []
        }"#;
        let mut strategy: Strategy = serde_json::from_str(json).expect("parse schema 6");
        assert_eq!(strategy.routing_profile, RoutingProfile::Allowlist);
        assert!(strategy.migrate());
        assert_eq!(strategy.schema, STRATEGY_SCHEMA);
        assert_eq!(strategy.routing_profile, RoutingProfile::Allowlist);
    }

    #[test]
    fn schema_seven_defaults_dns_ipv4_only_and_migrates_to_eight() {
        let json = r#"{
            "schema": 7,
            "exclude_filter": "",
            "subscriptions": [],
            "groups": [],
            "rule_sets": [{
                "id": "bili",
                "name": "Bilibili",
                "via": "DIRECT",
                "matchers": [{"kind": "suffix", "value": "bilivideo.com"}]
            }]
        }"#;
        let mut strategy: Strategy = serde_json::from_str(json).expect("parse schema 7");
        assert!(!strategy.rule_sets[0].dns_ipv4_only);
        assert!(strategy.migrate());
        assert_eq!(strategy.schema, STRATEGY_SCHEMA);
        assert!(!strategy.rule_sets[0].dns_ipv4_only);
    }

    #[test]
    fn schema_eight_defaults_tailscale_off_and_migrates_to_nine() {
        assert!(!Strategy::default().tailscale);
        let json = r#"{
            "schema": 8,
            "exclude_filter": "",
            "subscriptions": [],
            "groups": [],
            "rule_sets": []
        }"#;
        let mut strategy: Strategy = serde_json::from_str(json).expect("parse schema 8");
        assert!(!strategy.tailscale);
        assert!(strategy.migrate());
        assert_eq!(strategy.schema, 9);
        assert!(!strategy.tailscale);
    }

    #[test]
    fn tailscale_port_must_fit_and_avoid_dns() {
        let mut strategy = Strategy {
            tailscale: true,
            ..Strategy::default()
        };
        assert!(strategy.validate().is_ok());
        strategy.mixed_port = crate::endpoints::MAX_MIXED_PORT;
        assert!(strategy.validate().is_err());
        strategy.tailscale = false;
        assert!(strategy.validate().is_ok());
        strategy.tailscale = true;
        strategy.mixed_port = crate::endpoints::DNS_LISTEN_PORT - 108;
        strategy.system_extension = true;
        assert!(strategy.validate().is_err());
    }

    #[test]
    fn tailscale_proxy_name_is_reserved() {
        let mut strategy = Strategy::default();
        strategy
            .groups
            .push(Group::all_nodes("MyProxy-Tailscale".into(), "select".into()));
        assert!(strategy.validate().is_err());
    }

    #[test]
    fn unmatched_group_migrates_to_group_profile() {
        let json = r#"{
            "schema": 6,
            "exclude_filter": "",
            "unmatched_via": "PROXY",
            "subscriptions": [],
            "groups": [],
            "rule_sets": []
        }"#;
        let mut strategy: Strategy = serde_json::from_str(json).expect("parse schema 6");
        assert!(strategy.migrate());
        assert_eq!(strategy.schema, STRATEGY_SCHEMA);
        assert_eq!(strategy.routing_profile, RoutingProfile::Group);
        assert_eq!(strategy.unmatched_via, "PROXY");
    }

    #[test]
    fn inbound_mode_roundtrips_json() {
        let mut strategy = Strategy::default();
        strategy.mixed_mode = InboundMode::Global;
        strategy.extension_mode = InboundMode::Direct;
        let json = serde_json::to_string(&strategy).expect("serialize");
        let parsed: Strategy = serde_json::from_str(&json).expect("parse");
        assert_eq!(parsed.mixed_mode, InboundMode::Global);
        assert_eq!(parsed.extension_mode, InboundMode::Direct);
        assert!(json.contains("\"mixed_mode\":\"global\""));
        assert!(json.contains("\"extension_mode\":\"direct\""));
    }

    #[test]
    fn missing_global_selected_defaults_empty() {
        let json = r#"{
            "schema": 7,
            "exclude_filter": "",
            "subscriptions": [],
            "groups": [],
            "rule_sets": []
        }"#;
        let strategy: Strategy = serde_json::from_str(json).expect("parse");
        assert!(strategy.global_selected.is_empty());
        assert!(!strategy.uses_global());
    }

    #[test]
    fn ensure_global_selected_uses_default_group() {
        let mut strategy = Strategy::default();
        assert!(strategy.ensure_global_selected());
        assert_eq!(strategy.global_selected, "PROXY");
        assert!(!strategy.ensure_global_selected());
        assert!(strategy.set_global_selected("DIRECT".into()));
        assert_eq!(strategy.global_selected, "DIRECT");
        assert!(!strategy.set_global_selected("  ".into()));
    }

    #[test]
    fn mixed_port_must_leave_room_for_private_listeners() {
        let mut strategy = Strategy::default();
        for (port, valid) in [(0, false), (1, true), (65428, true), (65429, false)] {
            strategy.mixed_port = port;
            assert_eq!(strategy.validate().is_ok(), valid, "port {port}");
        }
        strategy.system_extension = true;
        for port in [946, 1052, 1053] {
            strategy.mixed_port = port;
            assert!(strategy.validate().is_err(), "DNS collision at {port}");
        }
    }

    fn temp_json(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("myproxy-strategy-{}", Uuid::new_v4()));
        fs::create_dir_all(&dir).expect("temp dir");
        dir.join(name)
    }

    #[test]
    fn export_to_roundtrips_through_load_from() {
        let mut strategy = Strategy::default();
        strategy.mixed_port = 7891;
        strategy.developer_mode = true;
        let path = temp_json("strategy.json");
        export_to(&strategy, &path).expect("export");
        let loaded = load_from(&path).expect("load export");
        assert_eq!(loaded, strategy);
        let _ = fs::remove_dir_all(path.parent().expect("parent"));
    }

    #[test]
    fn parse_import_migrates_schema_5() {
        let path = temp_json("old.json");
        fs::write(
            &path,
            r#"{
            "schema": 5,
            "exclude_filter": "",
            "subscriptions": [],
            "groups": [],
            "rule_sets": []
        }"#,
        )
        .expect("write");
        let imported = parse_import(&path).expect("parse schema 5");
        assert_eq!(imported.schema, STRATEGY_SCHEMA);
        assert_eq!(imported.mixed_mode, InboundMode::Rule);
        assert_eq!(imported.routing_profile, RoutingProfile::Allowlist);
        let _ = fs::remove_dir_all(path.parent().expect("parent"));
    }

    #[test]
    fn parse_import_rejects_empty_and_non_object() {
        let empty = temp_json("empty.json");
        fs::write(&empty, "   ").expect("write empty");
        assert!(parse_import(&empty).is_err());

        let array = temp_json("array.json");
        fs::write(&array, "[]").expect("write array");
        assert!(parse_import(&array).is_err());

        let invalid = temp_json("bad.json");
        fs::write(&invalid, "{not json").expect("write bad");
        assert!(parse_import(&invalid).is_err());
        let _ = fs::remove_dir_all(empty.parent().expect("parent"));
        let _ = fs::remove_dir_all(array.parent().expect("parent"));
        let _ = fs::remove_dir_all(invalid.parent().expect("parent"));
    }

    #[test]
    fn backup_strategy_keeps_previous_bytes() {
        let dir = std::env::temp_dir().join(format!("myproxy-bak-{}", Uuid::new_v4()));
        fs::create_dir_all(&dir).expect("temp dir");
        let current = dir.join("strategy.json");
        fs::write(&current, "{\"schema\":7}").expect("write current");
        let backup = backup_strategy_at(&current)
            .expect("backup")
            .expect("backup path");
        assert!(backup
            .file_name()
            .and_then(|name| name.to_str())
            .is_some_and(|name| name.starts_with("strategy.json.bak-import-")));
        assert_eq!(
            fs::read_to_string(&backup).expect("read backup"),
            "{\"schema\":7}"
        );
        assert_eq!(
            fs::read_to_string(&current).expect("read current"),
            "{\"schema\":7}"
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn parse_import_failure_leaves_existing_file() {
        let dir = std::env::temp_dir().join(format!("myproxy-keep-{}", Uuid::new_v4()));
        fs::create_dir_all(&dir).expect("temp dir");
        let current = dir.join("strategy.json");
        fs::write(&current, "keep-me").expect("write current");
        let bad = dir.join("bad.json");
        fs::write(&bad, "[]").expect("write bad");
        assert!(parse_import(&bad).is_err());
        assert_eq!(
            fs::read_to_string(&current).expect("read current"),
            "keep-me"
        );
        let _ = fs::remove_dir_all(&dir);
    }

    fn sub(id: &str, name: &str, url: &str) -> Subscription {
        Subscription {
            id: id.into(),
            name: name.into(),
            url: url.into(),
        }
    }

    fn strategy_with_subs(subs: Vec<Subscription>) -> Strategy {
        let mut strategy = Strategy::default();
        strategy.subscriptions = subs;
        strategy
    }

    #[test]
    fn subscription_patch_rejects_empty() {
        assert!(SubscriptionPatch::new(None, None).is_err());
        assert!(SubscriptionPatch::new(Some("".into()), None).is_err());
        assert!(SubscriptionPatch::new(None, Some("  ".into())).is_err());
        assert!(SubscriptionPatch::parse(Some("".into()), Some("https://x".into())).is_err());
        let patch = SubscriptionPatch::new(Some("  HK  ".into()), None).expect("name");
        let mut strategy = strategy_with_subs(vec![sub("1", "old", "https://a")]);
        let edit = strategy
            .update_subscription("1", patch)
            .expect("update");
        assert_eq!(edit.name, "HK");
    }

    #[test]
    fn find_subscription_by_id_and_name() {
        let strategy = strategy_with_subs(vec![sub("abc", "HongKong", "https://a")]);
        assert_eq!(strategy.find_subscription("abc").unwrap().name, "HongKong");
        assert_eq!(
            strategy.find_subscription("hongkong").unwrap().id,
            "abc"
        );
        assert!(strategy.find_subscription("missing").is_none());
    }

    #[test]
    fn update_subscription_not_found_and_duplicate() {
        let mut strategy = strategy_with_subs(vec![
            sub("1", "A", "https://a"),
            sub("2", "B", "https://b"),
        ]);
        let before = strategy.clone();
        let err = strategy
            .update_subscription("missing", SubscriptionPatch::new(Some("X".into()), None).unwrap())
            .unwrap_err();
        assert!(err.to_string().contains("subscription not found"));
        assert_eq!(strategy, before);

        let err = strategy
            .update_subscription("1", SubscriptionPatch::new(Some("b".into()), None).unwrap())
            .unwrap_err();
        assert!(err.to_string().contains("duplicate subscription name"));
        assert_eq!(strategy, before);
    }

    #[test]
    fn url_only_patch_rewrites_nothing() {
        let mut strategy = strategy_with_subs(vec![sub("1", "A", "https://a")]);
        let mut group = Group::all_nodes("PROXY".into(), "select".into());
        group.sources = vec!["A".into()];
        group.include = vec!["A · n1".into()];
        strategy.groups = vec![group];
        let edit = strategy
            .update_subscription(
                "1",
                SubscriptionPatch::new(None, Some("https://b".into())).unwrap(),
            )
            .expect("url");
        assert!(edit.changed());
        assert!(edit.url_changed);
        assert!(edit.renamed_from.is_none());
        assert_eq!(edit.refs_rewritten, 0);
        assert_eq!(strategy.groups[0].sources, vec!["A".to_string()]);
        assert_eq!(strategy.groups[0].include, vec!["A · n1".to_string()]);
        assert_eq!(strategy.subscriptions[0].url, "https://b");
    }

    #[test]
    fn rename_rewrites_sources_pins_and_targets() {
        let mut strategy = strategy_with_subs(vec![sub("1", "Old", "https://a")]);
        let mut group = Group::all_nodes("PROXY".into(), "select".into());
        group.sources = vec!["old".into(), "Other".into()];
        group.include = vec!["Old · pin".into(), "Other · x".into()];
        group.exclude = vec!["Old · block".into()];
        group.selected = "Old · pick".into();
        strategy.groups = vec![group];
        strategy.global_selected = "Old · g".into();
        strategy.unmatched_via = "Old · bare".into();
        strategy.rule_sets = vec![RuleSet {
            id: "r1".into(),
            name: "r1".into(),
            via: "node:Old · via".into(),
            dns_ipv4_only: false,
            matchers: vec![],
        }];
        strategy.rule_sets.push(RuleSet {
            id: "r2".into(),
            name: "r2".into(),
            via: "gfw:PROXY".into(),
            dns_ipv4_only: false,
            matchers: vec![],
        });
        strategy.rule_sets.push(RuleSet {
            id: "r3".into(),
            name: "r3".into(),
            via: "DIRECT".into(),
            dns_ipv4_only: false,
            matchers: vec![],
        });
        strategy.rule_sets.push(RuleSet {
            id: "r4".into(),
            name: "r4".into(),
            via: "group:PROXY".into(),
            dns_ipv4_only: false,
            matchers: vec![],
        });

        let edit = strategy
            .update_subscription(
                "Old",
                SubscriptionPatch::new(Some("New".into()), None).unwrap(),
            )
            .expect("rename");
        assert_eq!(edit.renamed_from.as_deref(), Some("Old"));
        assert_eq!(edit.refs_rewritten, 7);
        assert_eq!(strategy.subscriptions[0].name, "New");
        assert_eq!(
            strategy.groups[0].sources,
            vec!["New".to_string(), "Other".to_string()]
        );
        assert_eq!(
            strategy.groups[0].include,
            vec!["New · pin".to_string(), "Other · x".to_string()]
        );
        assert_eq!(strategy.groups[0].exclude, vec!["New · block".to_string()]);
        assert_eq!(strategy.groups[0].selected, "New · pick");
        assert_eq!(strategy.global_selected, "New · g");
        assert_eq!(strategy.unmatched_via, "New · bare");
        assert_eq!(strategy.rule_sets[0].via, "node:New · via");
        assert_eq!(strategy.rule_sets[1].via, "gfw:PROXY");
        assert_eq!(strategy.rule_sets[2].via, "DIRECT");
        assert_eq!(strategy.rule_sets[3].via, "group:PROXY");
    }

    #[test]
    fn longest_prefix_ownership_disambiguates_nested_names() {
        let mut strategy = strategy_with_subs(vec![
            sub("1", "A", "https://a"),
            sub("2", "A · X", "https://x"),
        ]);
        let mut group = Group::all_nodes("PROXY".into(), "select".into());
        group.include = vec!["A · n".into(), "A · X · n".into()];
        strategy.groups = vec![group];

        strategy
            .update_subscription("1", SubscriptionPatch::new(Some("B".into()), None).unwrap())
            .expect("rename A");
        assert_eq!(
            strategy.groups[0].include,
            vec!["B · n".to_string(), "A · X · n".to_string()]
        );

        strategy
            .update_subscription("2", SubscriptionPatch::new(Some("C".into()), None).unwrap())
            .expect("rename A · X");
        assert_eq!(
            strategy.groups[0].include,
            vec!["B · n".to_string(), "C · n".to_string()]
        );
    }

    #[test]
    fn group_named_like_node_is_not_rewritten() {
        let mut strategy = strategy_with_subs(vec![sub("1", "Old", "https://a")]);
        strategy.groups = vec![
            Group::all_nodes("PROXY".into(), "select".into()),
            Group::all_nodes("Old · x".into(), "select".into()),
        ];
        strategy.rule_sets = vec![RuleSet {
            id: "r1".into(),
            name: "r1".into(),
            via: "Old · x".into(),
            dns_ipv4_only: false,
            matchers: vec![],
        }];
        strategy
            .update_subscription("1", SubscriptionPatch::new(Some("New".into()), None).unwrap())
            .expect("rename");
        assert_eq!(strategy.rule_sets[0].via, "Old · x");
        assert_eq!(strategy.groups[1].name, "Old · x");
    }

    #[test]
    fn case_only_rename_rewrites_node_prefix() {
        let mut strategy = strategy_with_subs(vec![sub("1", "hk", "https://a")]);
        let mut group = Group::all_nodes("PROXY".into(), "select".into());
        group.include = vec!["hk · n1".into()];
        strategy.groups = vec![group];
        let edit = strategy
            .update_subscription("1", SubscriptionPatch::new(Some("HK".into()), None).unwrap())
            .expect("case");
        assert_eq!(edit.renamed_from.as_deref(), Some("hk"));
        assert_eq!(strategy.groups[0].include, vec!["HK · n1".to_string()]);
    }

    #[test]
    fn second_identical_patch_is_idempotent() {
        let mut strategy = strategy_with_subs(vec![sub("1", "Old", "https://a")]);
        let mut group = Group::all_nodes("PROXY".into(), "select".into());
        group.sources = vec!["Old".into()];
        strategy.groups = vec![group];
        let patch = SubscriptionPatch::new(Some("New".into()), Some("https://b".into())).unwrap();
        let first = strategy.update_subscription("1", patch.clone()).expect("first");
        assert!(first.changed());
        assert_eq!(first.refs_rewritten, 1);
        let second = strategy.update_subscription("1", patch).expect("second");
        assert!(!second.changed());
        assert_eq!(second.refs_rewritten, 0);
        assert_eq!(strategy.groups[0].sources, vec!["New".to_string()]);
    }

    #[test]
    fn dns_ipv4_only_requires_a_domain_or_suffix_matcher() {
        let mut strategy = Strategy::default();
        strategy.rule_sets = vec![RuleSet {
            id: "app-only".into(),
            name: "App only".into(),
            via: "DIRECT".into(),
            dns_ipv4_only: true,
            matchers: vec![Matcher::app("Safari".into())],
        }];
        let error = strategy.validate().expect_err("app-only DNS rule must fail");
        assert!(error.to_string().contains("domain or suffix"));
    }

    #[test]
    fn dns_ipv4_only_requires_a_direct_rule() {
        let mut strategy = Strategy::default();
        strategy.rule_sets = vec![RuleSet {
            id: "proxy-domain".into(),
            name: "Proxy domain".into(),
            via: "PROXY".into(),
            dns_ipv4_only: true,
            matchers: vec![Matcher::suffix("example.com".into())],
        }];
        let error = strategy.validate().expect_err("proxy DNS rule must fail");
        assert!(error.to_string().contains("DIRECT"));
    }

    #[test]
    fn differs_from_applied_ignores_empty_intent_selections_only() {
        let mut intent = Strategy::default();
        let mut applied = intent.clone();
        applied.global_selected = "Node A".into();
        applied.groups[0].selected = "Node B".into();
        assert!(!intent.differs_from_applied(&applied));

        intent.global_selected = "Node C".into();
        assert!(intent.differs_from_applied(&applied));
        intent.global_selected = "Node A".into();
        assert!(!intent.differs_from_applied(&applied));

        intent.groups[0].selected = "Node X".into();
        assert!(intent.differs_from_applied(&applied));
        intent.groups[0].selected = "Node B".into();
        assert!(!intent.differs_from_applied(&applied));

        intent.mixed_port += 1;
        assert!(intent.differs_from_applied(&applied));
    }

    #[test]
    fn differs_from_applied_ignores_launch_and_ui_only_preferences() {
        let mut intent = Strategy::default();
        let applied = intent.clone();
        intent.launch_at_login = !applied.launch_at_login;
        intent.silent_launch = !applied.silent_launch;
        intent.lite_mode = !applied.lite_mode;
        intent.connect_on_launch = !applied.connect_on_launch;
        intent.update_channel = Some(crate::updates::UpdateChannel::Nightly);
        assert!(!intent.differs_from_applied(&applied));

        // developer_mode changes compiled mihomo log-level, so it must remain dirty.
        intent.developer_mode = !applied.developer_mode;
        assert!(intent.differs_from_applied(&applied));
    }
}
