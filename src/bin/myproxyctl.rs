use anyhow::{bail, Context, Result};
use clap::{Args, Parser, Subcommand};
use myproxy::catalog;
use myproxy::controller;
use myproxy::host_control::{self, Request, Snapshot};
use myproxy::network_extension;
use myproxy::paths;
use myproxy::strategy::{
    self, InboundMode, Matcher, RoutingProfile, Strategy, SubscriptionPatch, GLOBAL_GROUP,
};
use myproxy::supervisor::Supervisor;
use myproxy::tailscale::TailscaleState;
use myproxy::traffic::model::{
    format_short_utc, now_unix_secs, parse_duration_secs, parse_timestamp, AgentKind,
    ConnectionRecord, ConnectionSort, GroupBy, Inbound, SummaryRow, TimeRange, Timeline,
    TrafficFilter,
};
use myproxy::traffic::store::TrafficReader;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

#[derive(Parser)]
#[command(name = "myproxyctl", version = myproxy::updates::VERSION, about = "Configure myproxy without the window")]
struct Cli {
    /// Emit one JSON value on stdout for Agent and automation use.
    #[arg(long, global = true)]
    json: bool,
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    Capabilities,
    Log {
        /// app or mihomo
        #[arg(long, default_value = "app", value_parser = ["app", "mihomo"])]
        source: String,
        #[arg(long, default_value_t = 80)]
        lines: usize,
    },
    Status,
    /// Continuously emit runtime health snapshots. Use --json for JSONL.
    Monitor {
        #[arg(long, default_value_t = 10)]
        interval: u64,
        #[arg(long)]
        once: bool,
    },
    Apply,
    Connect,
    Disconnect,
    Port {
        port: u16,
    },
    /// Bind Mixed on every interface. Controller, DNS, and extension listeners stay local.
    MixedLan {
        state: String,
    },
    Tun {
        state: String,
    },
    Extension {
        state: String,
    },
    /// Embedded tailscaled that carries tailnet destinations.
    Tailscale {
        state: String,
    },
    /// Mixed inbound routing: `rule`, `proxy`, `global`, or `direct`.
    MixedMode {
        mode: Option<String>,
    },
    /// System Extension inbound routing: `rule`, `proxy`, `global`, or `direct`.
    ExtensionMode {
        mode: Option<String>,
    },
    /// Mihomo GLOBAL selector: omit to read, pass a member to switch.
    Global {
        name: Option<String>,
    },
    /// Rule-page fallback: `allowlist`, `gfwlist`, `group`, or `chinadirect`.
    Routing {
        profile: Option<String>,
        via: Option<String>,
    },
    /// Compat for unmatched traffic: `direct` → allowlist, a group name → group.
    Unmatched {
        /// `direct`, `group` (the default group), or a group name such as `default` / `PROXY`.
        via: Option<String>,
    },
    Filter {
        #[arg(long)]
        set: Option<String>,
    },
    Subscription {
        #[command(subcommand)]
        cmd: SubCmd,
    },
    Group {
        #[command(subcommand)]
        cmd: GroupCmd,
    },
    Rule {
        #[command(subcommand)]
        cmd: RuleCmd,
    },
    /// Write the current strategy JSON. Omit the path to use Downloads.
    Export {
        path: Option<std::path::PathBuf>,
    },
    /// Replace the live strategy from a JSON file after writing a backup.
    Import {
        path: std::path::PathBuf,
    },
    /// Write status, resource use, and log tails to one file. Omit the path to use Downloads.
    Diag {
        path: Option<std::path::PathBuf>,
    },
    /// Query recorded traffic history (read-only; never launches the Host).
    Traffic {
        #[command(subcommand)]
        cmd: TrafficCmd,
    },
}

#[derive(Args, Debug, Clone)]
struct TrafficRangeArgs {
    /// Relative lookback window (e.g. 15m, 24h, 7d). Ignored if --from is set.
    #[arg(long)]
    since: Option<String>,
    /// Range start (RFC3339, unix epoch seconds, 'now', or '-<duration>').
    #[arg(long)]
    from: Option<String>,
    /// Range end (RFC3339, unix epoch seconds, 'now', or '-<duration>'). Defaults to now.
    #[arg(long)]
    to: Option<String>,
}

#[derive(Args, Debug, Clone)]
struct TrafficFilterArgs {
    /// Filter by app key or display label.
    #[arg(long)]
    app: Option<String>,
    /// Filter by agent (claude, codex, agy, cursor, gemini, ...).
    #[arg(long)]
    agent: Option<String>,
    /// Filter by destination host (exact, or leading '.domain' / '*.domain' for suffix).
    #[arg(long)]
    host: Option<String>,
    /// Filter by outbound proxy chain.
    #[arg(long)]
    chain: Option<String>,
    /// Filter by inbound (mixed, extension, other).
    #[arg(long)]
    inbound: Option<String>,
}

#[derive(Subcommand, Debug)]
enum TrafficCmd {
    /// Aggregate traffic by app, agent, host, chain, or inbound.
    Summary {
        #[command(flatten)]
        range: TrafficRangeArgs,
        #[arg(long, default_value = "app")]
        by: String,
        #[command(flatten)]
        filter: TrafficFilterArgs,
        #[arg(long)]
        limit: Option<usize>,
    },
    /// Time-series traffic buckets with top-N series and unattributed delta.
    Timeline {
        #[command(flatten)]
        range: TrafficRangeArgs,
        /// Bucket width (e.g. 1m, 5m, 1h). Defaults automatically to range span.
        #[arg(long)]
        bucket: Option<String>,
        #[arg(long, default_value = "app")]
        by: String,
        #[arg(long, default_value_t = 5)]
        top: usize,
        #[command(flatten)]
        filter: TrafficFilterArgs,
    },
    /// List recorded connections overlapping a time range or active at a timestamp.
    Connections {
        #[command(flatten)]
        range: TrafficRangeArgs,
        /// Inspect connections active at one point in time (RFC3339 or unix epoch).
        #[arg(long)]
        at: Option<String>,
        #[command(flatten)]
        filter: TrafficFilterArgs,
        /// Sort order: bytes or start.
        #[arg(long, default_value = "bytes")]
        sort: String,
        #[arg(long, default_value_t = 50)]
        limit: usize,
    },
}

#[derive(Subcommand)]
enum SubCmd {
    List,
    /// Refresh subscriptions explicitly and apply the resulting catalog.
    Refresh,
    Add {
        url: String,
        #[arg(long)]
        name: Option<String>,
    },
    Remove {
        id: String,
    },
    /// Rename and/or change URL. Persist-only; rewrites group sources and node references.
    Set {
        /// Subscription id or name (case-insensitive).
        key: String,
        #[arg(long)]
        name: Option<String>,
        #[arg(long)]
        url: Option<String>,
    },
}

#[derive(Subcommand)]
enum GroupCmd {
    List,
    Add {
        name: String,
        #[arg(long, default_value = "select", value_parser = ["select", "fallback", "url-test"])]
        kind: String,
        #[arg(long)]
        all: bool,
        #[arg(long)]
        source: Vec<String>,
        #[arg(long = "contains")]
        contains: Vec<String>,
        #[arg(long = "not-contains")]
        not_contains: Vec<String>,
    },
    Set {
        name: String,
        /// Rename the group and update every group reference.
        #[arg(long)]
        rename: Option<String>,
        #[arg(long, value_parser = ["select", "fallback", "url-test"])]
        kind: Option<String>,
        #[arg(long)]
        all: Option<bool>,
        #[arg(long)]
        source: Vec<String>,
        #[arg(long = "contains")]
        contains: Vec<String>,
        #[arg(long = "not-contains")]
        not_contains: Vec<String>,
    },
    Remove {
        name: String,
    },
    Include {
        group: String,
        node: String,
    },
    Exclude {
        group: String,
        node: String,
    },
}

#[derive(Subcommand)]
enum RuleCmd {
    List,
    Add {
        #[arg(long)]
        name: Option<String>,
        #[arg(long, default_value = "")]
        app: String,
        #[arg(long, default_value = "")]
        domain: String,
        #[arg(long, default_value = "")]
        suffix: String,
        #[arg(long, default_value = "")]
        keyword: String,
        #[arg(long, default_value = "")]
        cidr: String,
        #[arg(long)]
        via: String,
    },
    Remove {
        id: String,
    },
}

fn main() -> std::process::ExitCode {
    let cli = Cli::parse();
    let json = cli.json;
    myproxy::log::init();
    match run(cli) {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(error) => {
            if json {
                eprintln!("{}", serde_json::json!({"error": format!("{error:#}")}));
            } else {
                eprintln!("Error: {error:#}");
            }
            std::process::ExitCode::FAILURE
        }
    }
}

fn tailscale_summary(state: &TailscaleState) -> String {
    match state {
        TailscaleState::Off => "off".into(),
        TailscaleState::Starting => "starting".into(),
        TailscaleState::NeedsLogin { url: Some(url) } => format!("needs login: {url}"),
        TailscaleState::NeedsLogin { url: None } => "needs login".into(),
        TailscaleState::Running { ips } => format!("running {}", ips.join(" ")),
        TailscaleState::Failed { reason } => format!("failed: {reason}"),
    }
}

fn save_strategy(strategy: &Strategy) -> Result<()> {
    host_control::refuse_unbundled_extension_enable(strategy.system_extension)?;
    strategy.save()
}

fn run(cli: Cli) -> Result<()> {
    let json = cli.json;
    match cli.command {
        Commands::Capabilities => {
            let commands = [
                "status",
                "apply",
                "connect",
                "disconnect",
                "port",
                "mixed-lan",
                "tun",
                "extension",
                "tailscale",
                "mixed-mode",
                "extension-mode",
                "global",
                "routing",
                "unmatched",
                "filter",
                "subscription",
                "group",
                "rule",
                "export",
                "import",
                "diag",
                "log",
                "monitor",
                "traffic",
            ];
            emit(
                json,
                serde_json::json!({"commands": commands, "json": true, "version": myproxy::updates::VERSION}),
                commands.join(" "),
            );
        }
        Commands::Log { source, lines } => {
            let path = match source.as_str() {
                "mihomo" => paths::mihomo_log_path()?,
                _ => paths::app_log_path()?,
            };
            if !path.exists() {
                emit(
                    json,
                    serde_json::json!({"source": source, "lines": [], "path": path.display().to_string()}),
                    format!("no log yet: {}", path.display()),
                );
                return Ok(());
            }
            let lines = myproxy::log::tail_file(&path, lines)?;
            if json {
                println!(
                    "{}",
                    serde_json::json!({"source": source, "lines": lines, "path": path.display().to_string()})
                );
            } else {
                for line in lines {
                    println!("{line}");
                }
            }
        }
        Commands::Monitor { interval, once } => {
            let interval = interval.max(1);
            loop {
                match host_control::request(Request::Status) {
                    Ok(snapshot) => emit_monitor(json, &snapshot),
                    Err(error) if once => return Err(error),
                    Err(error) => {
                        if json {
                            println!(
                                "{}",
                                serde_json::json!({
                                    "observed_at": unix_millis(),
                                    "error": format!("{error:#}"),
                                    "app_log": paths::app_log_path()?.display().to_string(),
                                    "mihomo_log": paths::mihomo_log_path()?.display().to_string(),
                                })
                            );
                        } else {
                            eprintln!("monitor error: {error:#}");
                        }
                    }
                }
                if once {
                    break;
                }
                std::thread::sleep(Duration::from_secs(interval));
            }
        }
        Commands::Status => {
            let strategy = Strategy::load()?;
            let catalog = catalog::Catalog::load()?;
            let snapshot = host_control::request(Request::Status)?;
            let runtime = snapshot.runtime;
            let controller_ready = snapshot.controller_ready;
            let core_health = snapshot.core_health;
            let extension = snapshot.extension;
            let extension_warnings = snapshot.extension_warnings;
            let unmatched = myproxy::strategy::unmatched_target(&strategy);
            // The node answers on its own socket, so no Host IPC is needed.
            let node = myproxy::tailscale::query();
            let mut tailscale = serde_json::to_value(&node)?;
            tailscale["enabled"] = strategy.tailscale.into();
            emit(json, serde_json::json!({
                "mixed_port": strategy.mixed_port,
                "mixed_lan": strategy.mixed_lan,
                "mixed_mode": strategy.mixed_mode.as_str(),
                "global": strategy.global_selected,
                "tun": strategy.tun,
                "extension": strategy.system_extension,
                "extension_mode": strategy.extension_mode.as_str(),
                "routing": strategy.routing_profile.as_str(),
                "unmatched": unmatched,
                "unmatched_via": strategy.unmatched_via,
                "subscriptions": strategy.subscriptions.len(),
                "nodes": catalog.nodes.len(),
                "excluded": catalog.excluded.len(),
                "refresh_warnings": catalog.refresh_warnings(),
                "groups": strategy.groups.len(),
                "rules": strategy.rule_sets.len(),
                "operation": snapshot.operation,
                "core_health": core_health,
                "runtime": runtime.as_ref().map(|identity| serde_json::json!({
                    "generation": identity.generation,
                    "mixed_port": identity.mixed_port,
                    "mixed_lan": identity.mixed_lan,
                    "controller_ready": controller_ready,
                })),
                "extension_runtime": extension,
                "extension_warnings": &extension_warnings,
                "tailscale": tailscale,
                "strategy": paths::strategy_path()?.display().to_string(),
            }), format!(
                "saved mixed-port {}  mixed-lan {}  mixed-mode {}  tun {}  extension {}  routing {}  unmatched {}\nruntime {}  mixed-lan {}  controller {}  core {} proxy {} failures {} recoveries {} egress {}  extension {}  DNS {}\nsubs {}  nodes {}  excluded {}  groups {}  rules {}",
                strategy.mixed_port, strategy.mixed_lan, strategy.mixed_mode.as_str(), strategy.tun,
                strategy.system_extension, strategy.routing_profile.as_str(), unmatched,
                runtime.as_ref().map(|identity| format!("mixed-port {} (generation {})", identity.mixed_port, identity.generation))
                    .unwrap_or_else(|| "disconnected / unverified".into()),
                runtime.as_ref().map(|identity| identity.mixed_lan).unwrap_or(false),
                if controller_ready { "ready" } else { "unavailable" },
                if core_health.ready { "ready" } else { "unavailable" },
                if core_health.proxy_now.is_empty() { "-" } else { &core_health.proxy_now },
                core_health.consecutive_failures,
                core_health.recoveries,
                format_egress(&core_health),
                if extension.observed { extension.phase_label() } else { "unknown" },
                if extension.observed { extension.dns_label() } else { "unknown" },
                strategy.subscriptions.len(), catalog.nodes.len(), catalog.excluded.len(),
                strategy.groups.len(), strategy.rule_sets.len()
            ));
            if !json {
                for warning in catalog.refresh_warnings() {
                    println!("{warning}");
                }
                if let Some(message) = extension.message {
                    println!("{message}");
                }
                if let Some(message) = extension.dns_message {
                    println!("{message}");
                }
                for warning in &extension_warnings {
                    println!("warning: {warning}");
                }
                println!(
                    "tailscale {}  node {}",
                    if strategy.tailscale { "on" } else { "off" },
                    tailscale_summary(&node)
                );
                println!("strategy {}", paths::strategy_path()?.display());
            }
        }
        Commands::Apply => {
            report_applied(json, host_control::request(Request::Apply { refresh: false })?)?;
        }
        Commands::Connect => {
            let strategy = Strategy::load()?;
            let snapshot = host_control::request(Request::Connect)?;
            let extension = &snapshot.extension;
            let extension_warnings = &snapshot.extension_warnings;
            let runtime = snapshot.runtime;
            emit(
                json,
                serde_json::json!({
                    "status": "core_ready",
                    "mixed_port": runtime.as_ref().map(|identity| identity.mixed_port),
                    "extension_runtime": extension,
                    "extension_warnings": extension_warnings,
                    "extension_request_cancelled": false,
                }),
                format!(
                    "Mihomo ready; Mixed :{}; extension {}; DNS {}",
                    runtime
                        .as_ref()
                        .map(|identity| identity.mixed_port)
                        .unwrap_or(strategy.mixed_port),
                    extension.phase_label(),
                    extension.dns_label(),
                ),
            );
            host_control::check_outcome(&snapshot)?;
        }
        Commands::Disconnect => {
            let snapshot = host_control::request(Request::Disconnect)?;
            let extension = &snapshot.extension;
            let extension_warnings = &snapshot.extension_warnings;
            let complete = network_extension::capture_released_for_core_stop(extension);
            emit(
                json,
                serde_json::json!({
                    "status": if complete { "disconnected" } else { "core_stopped" },
                    "extension_runtime": extension,
                    "extension_warnings": extension_warnings,
                    "extension_request_cancelled": false,
                }),
                format!(
                    "Mihomo stopped; extension {}; DNS {}",
                    extension.phase_label(),
                    extension.dns_label()
                ),
            );
            if !complete {
                bail!("core stopped, but System Extension shutdown is not confirmed");
            }
        }
        Commands::Port { port } => {
            let mut strategy = Strategy::load()?;
            strategy.mixed_port = port;
            save_strategy(&strategy)?;
            emit(
                json,
                serde_json::json!({"mixed_port": port, "status": "saved", "applied": false}),
                format!("saved mixed-port {port}; apply/connect to activate"),
            );
        }
        Commands::MixedLan { state } => {
            let on = match state.as_str() {
                "on" | "true" | "1" => true,
                "off" | "false" | "0" => false,
                _ => bail!("mixed-lan on|off"),
            };
            let mut strategy = Strategy::load()?;
            strategy.mixed_lan = on;
            strategy.save()?;
            emit(
                json,
                serde_json::json!({"mixed_lan": on, "mixed_port": strategy.mixed_port, "status": "saved", "applied": false}),
                format!(
                    "saved mixed-lan {}; apply/connect to activate",
                    if on { "on" } else { "off" }
                ),
            );
        }
        Commands::Tun { state } => {
            let on = match state.as_str() {
                "on" | "true" | "1" => true,
                "off" | "false" | "0" => false,
                _ => bail!("tun on|off"),
            };
            let mut strategy = Strategy::load()?;
            strategy.tun = on;
            if on {
                strategy.system_extension = false;
            }
            save_strategy(&strategy)?;
            emit(
                json,
                serde_json::json!({"tun": on, "extension": strategy.system_extension, "status": "saved", "applied": false}),
                format!(
                    "saved tun {}; apply/connect to activate",
                    if on { "on" } else { "off" }
                ),
            );
        }
        Commands::Extension { state } => {
            let on = match state.as_str() {
                "on" | "true" | "1" => true,
                "off" | "false" | "0" => false,
                _ => bail!("extension on|off"),
            };
            let mut strategy = Strategy::load()?;
            strategy.system_extension = on;
            if on {
                strategy.tun = false;
            }
            save_strategy(&strategy)?;
            emit(
                json,
                serde_json::json!({"extension": on, "tun": strategy.tun, "status": "saved", "applied": false}),
                format!(
                    "saved extension {}; apply/connect to activate",
                    if on { "on" } else { "off" }
                ),
            );
        }
        Commands::Tailscale { state } => {
            let on = match state.as_str() {
                "on" | "true" | "1" => true,
                "off" | "false" | "0" => false,
                _ => bail!("tailscale on|off"),
            };
            let mut strategy = Strategy::load()?;
            strategy.tailscale = on;
            save_strategy(&strategy)?;
            emit(
                json,
                serde_json::json!({"tailscale": on, "status": "saved", "applied": false}),
                format!(
                    "saved tailscale {}; apply/connect to activate",
                    if on { "on" } else { "off" }
                ),
            );
        }
        Commands::MixedMode { mode } => {
            let mut strategy = Strategy::load()?;
            if let Some(mode) = mode {
                strategy.mixed_mode = InboundMode::parse(&mode)?;
                if strategy.mixed_mode == InboundMode::Global {
                    strategy.ensure_global_selected();
                }
                save_strategy(&strategy)?;
            }
            emit(
                json,
                serde_json::json!({
                    "mixed_mode": strategy.mixed_mode.as_str(),
                    "global": strategy.global_selected.as_str(),
                }),
                format!("mixed-mode {}", strategy.mixed_mode.as_str()),
            );
        }
        Commands::ExtensionMode { mode } => {
            let mut strategy = Strategy::load()?;
            if let Some(mode) = mode {
                strategy.extension_mode = InboundMode::parse(&mode)?;
                if strategy.extension_mode == InboundMode::Global {
                    strategy.ensure_global_selected();
                }
                save_strategy(&strategy)?;
            }
            emit(
                json,
                serde_json::json!({
                    "extension_mode": strategy.extension_mode.as_str(),
                    "global": strategy.global_selected.as_str(),
                }),
                format!("extension-mode {}", strategy.extension_mode.as_str()),
            );
        }
        Commands::Global { name } => {
            let mut strategy = Strategy::load()?;
            let supervisor = adopted_supervisor(&strategy);
            let runtime = supervisor.runtime_identity();
            let mut live = None;
            if let Some(name) = name {
                let name = name.trim();
                if name.is_empty() {
                    bail!("global <node>");
                }
                if supervisor.is_busy() {
                    bail!("another core operation is in progress");
                }
                if let Some(identity) = runtime.as_ref() {
                    let groups = controller::fetch_proxies(identity.mixed_port)?;
                    let global = groups
                        .iter()
                        .find(|group| group.name == GLOBAL_GROUP)
                        .context("GLOBAL selector missing from the running core")?;
                    if !global.members.iter().any(|member| member.name == name) {
                        bail!("{name} is not a member of the running GLOBAL selector");
                    }
                } else {
                    let catalog = catalog::Catalog::load()?;
                    if !matches!(name, "DIRECT" | "REJECT")
                        && !strategy.groups.iter().any(|group| group.name == name)
                        && !catalog.nodes.iter().any(|node| {
                            node.name == name
                                && strategy
                                    .subscriptions
                                    .iter()
                                    .any(|sub| sub.name == node.subscription)
                        })
                    {
                        bail!("GLOBAL member does not exist: {name}");
                    }
                }
                strategy.set_global_selected(name.to_string());
                save_strategy(&strategy)?;
                if let Some(identity) = runtime {
                    supervisor
                        .select_proxy(identity, GLOBAL_GROUP, name)
                        .context("GLOBAL selection saved but not applied")?;
                    live = Some(name.to_string());
                }
            } else if let Some(identity) = runtime {
                let groups = controller::fetch_proxies(identity.mixed_port)?;
                let global = groups
                    .into_iter()
                    .find(|group| group.name == GLOBAL_GROUP)
                    .context("GLOBAL selector missing from the running core")?;
                live = Some(global.now);
            }
            emit(
                json,
                serde_json::json!({
                    "global": strategy.global_selected,
                    "live": live.is_some(),
                    "runtime_global": live,
                    "mixed_mode": strategy.mixed_mode.as_str(),
                    "extension_mode": strategy.extension_mode.as_str(),
                }),
                format!(
                    "global saved {}; runtime {}",
                    if strategy.global_selected.is_empty() {
                        "—"
                    } else {
                        &strategy.global_selected
                    },
                    live.as_deref().unwrap_or("disconnected")
                ),
            );
        }
        Commands::Routing { profile, via } => {
            let mut strategy = Strategy::load()?;
            if let Some(profile) = profile {
                let profile = RoutingProfile::parse(&profile)?;
                strategy.set_routing_profile(profile);
                if matches!(
                    profile,
                    RoutingProfile::Group | RoutingProfile::Chinadirect
                ) {
                    if let Some(via) = via.as_deref() {
                        let via = via.trim();
                        if via.is_empty() {
                            bail!("routing group <via>");
                        }
                        strategy.unmatched_via = if via.eq_ignore_ascii_case("group") {
                            strategy.default_group_name().to_string()
                        } else {
                            via.to_string()
                        };
                    }
                }
                save_strategy(&strategy)?;
            }
            let unmatched = myproxy::strategy::unmatched_target(&strategy);
            emit(
                json,
                serde_json::json!({
                    "routing": strategy.routing_profile.as_str(),
                    "unmatched": unmatched,
                    "unmatched_via": strategy.unmatched_via,
                }),
                format!(
                    "routing {} unmatched {}",
                    strategy.routing_profile.as_str(),
                    unmatched
                ),
            );
        }
        Commands::Unmatched { via } => {
            let mut strategy = Strategy::load()?;
            if let Some(via) = via {
                let via = via.trim();
                if via.is_empty() {
                    bail!("unmatched direct|<group>");
                }
                if via.eq_ignore_ascii_case("direct") {
                    strategy.set_routing_profile(RoutingProfile::Allowlist);
                    strategy.unmatched_via = "DIRECT".into();
                } else if via.eq_ignore_ascii_case("group") {
                    strategy.set_routing_profile(RoutingProfile::Group);
                    strategy.unmatched_via = strategy.default_group_name().to_string();
                } else if via.eq_ignore_ascii_case("gfwlist") || via.eq_ignore_ascii_case("gfw") {
                    strategy.set_routing_profile(RoutingProfile::Gfwlist);
                } else if via.eq_ignore_ascii_case("chinadirect")
                    || via.eq_ignore_ascii_case("china")
                {
                    strategy.set_routing_profile(RoutingProfile::Chinadirect);
                } else {
                    strategy.set_routing_profile(RoutingProfile::Group);
                    strategy.unmatched_via = via.to_string();
                }
                save_strategy(&strategy)?;
            }
            let unmatched = myproxy::strategy::unmatched_target(&strategy);
            emit(
                json,
                serde_json::json!({
                    "routing": strategy.routing_profile.as_str(),
                    "unmatched": unmatched,
                    "unmatched_via": strategy.unmatched_via,
                    "direct": myproxy::strategy::unmatched_is_direct(&strategy),
                }),
                format!(
                    "routing {} unmatched {}",
                    strategy.routing_profile.as_str(),
                    unmatched
                ),
            );
        }
        Commands::Filter { set } => {
            let mut strategy = Strategy::load()?;
            if let Some(value) = set {
                strategy.exclude_filter = value;
                save_strategy(&strategy)?;
            }
            emit(
                json,
                serde_json::json!({"exclude_filter": strategy.exclude_filter}),
                strategy.exclude_filter,
            );
        }
        Commands::Subscription { cmd } => match cmd {
            SubCmd::Refresh => {
                report_applied(json, host_control::request(Request::Apply { refresh: true })?)?;
            }
            SubCmd::List => {
                let subscriptions: Vec<_> = Strategy::load()?
                    .subscriptions
                    .into_iter()
                    .map(|sub| serde_json::json!({"id": sub.id, "name": sub.name}))
                    .collect();
                if json {
                    println!("{}", serde_json::json!({"subscriptions": subscriptions}));
                } else {
                    for sub in subscriptions {
                        println!(
                            "{}\t{}",
                            sub["id"].as_str().unwrap_or_default(),
                            sub["name"].as_str().unwrap_or_default()
                        );
                    }
                }
            }
            SubCmd::Add { url, name } => {
                let mut strategy = Strategy::load()?;
                let name = name.unwrap_or_else(|| infer_name(&url));
                let added = strategy.add_subscription(name.clone(), url);
                let id = added.id.clone();
                save_strategy(&strategy)?;
                emit(
                    json,
                    serde_json::json!({"status": "added", "id": id, "name": name}),
                    format!("added {id} {name}"),
                );
            }
            SubCmd::Remove { id } => {
                let mut strategy = Strategy::load()?;
                if !strategy.remove_subscription(&id) {
                    bail!("subscription not found");
                }
                save_strategy(&strategy)?;
                emit(
                    json,
                    serde_json::json!({"status": "removed", "id": id}),
                    format!("removed {id}"),
                );
            }
            SubCmd::Set { key, name, url } => {
                let patch = SubscriptionPatch::new(name, url)?;
                let mut strategy = Strategy::load()?;
                let edit = strategy.update_subscription(&key, patch)?;
                if edit.changed() {
                    save_strategy(&strategy)?;
                }
                emit(json, edit.to_json(), edit.summary());
            }
        },
        Commands::Group { cmd } => match cmd {
            GroupCmd::List => {
                let strategy = Strategy::load()?;
                let catalog = catalog::Catalog::load()?;
                if json {
                    let groups = strategy
                        .groups
                        .iter()
                        .map(|group| {
                            let mut value = serde_json::to_value(group)?;
                            value["members"] =
                                serde_json::json!(catalog::resolve_group_members(group, &catalog));
                            Ok(value)
                        })
                        .collect::<Result<Vec<_>>>()?;
                    println!("{}", serde_json::json!({"groups": groups}));
                } else {
                    for group in &strategy.groups {
                        let members = catalog::resolve_group_members(group, &catalog);
                        println!(
                            "{}\t{}\t{}\tmembers={}",
                            group.name,
                            group.kind,
                            group.policy_label(),
                            members.len()
                        );
                    }
                }
            }
            GroupCmd::Add {
                name,
                kind,
                all,
                source,
                contains,
                not_contains,
            } => {
                let kind = strategy::Group::parse_kind(&kind)?;
                let mut strategy = Strategy::load()?;
                let mut group = if all {
                    let mut group = strategy::Group::all_nodes(name.clone(), kind);
                    group.sources = source;
                    group
                } else {
                    strategy::Group::matching(name.clone(), kind, source, contains)
                };
                group.name_excludes = not_contains;
                strategy.add_group(group);
                save_strategy(&strategy)?;
                emit(
                    json,
                    serde_json::json!({"status": "added", "name": name}),
                    format!("added group {name}"),
                );
            }
            GroupCmd::Set {
                name,
                rename,
                kind,
                all,
                source,
                contains,
                not_contains,
            } => {
                let kind = kind
                    .as_deref()
                    .map(strategy::Group::parse_kind)
                    .transpose()?;
                let mut strategy = Strategy::load()?;
                let mut group = strategy
                    .groups
                    .iter()
                    .find(|group| group.name == name || group.id == name)
                    .cloned()
                    .context("group not found")?;
                let id = group.id.clone();
                if let Some(rename) = rename {
                    group.name = rename.trim().to_string();
                }
                if let Some(kind) = kind {
                    group.kind = kind;
                }
                if let Some(all) = all {
                    group.all_nodes = all;
                }
                if !source.is_empty() {
                    group.sources = source;
                }
                if !contains.is_empty() {
                    group.name_contains = contains;
                    group.all_nodes = false;
                }
                if !not_contains.is_empty() {
                    group.name_excludes = not_contains;
                }
                let name = group.name.clone();
                strategy.update_group(&id, group)?;
                save_strategy(&strategy)?;
                emit(
                    json,
                    serde_json::json!({"status": "updated", "name": name}),
                    format!("updated group {name}"),
                );
            }
            GroupCmd::Remove { name } => {
                let mut strategy = Strategy::load()?;
                strategy.remove_group_checked(&name)?;
                save_strategy(&strategy)?;
                emit(
                    json,
                    serde_json::json!({"status": "removed", "name": name}),
                    format!("removed group {name}"),
                );
            }
            GroupCmd::Include { group, node } => {
                let mut strategy = Strategy::load()?;
                {
                    let some = strategy
                        .group_mut(&group)
                        .ok_or_else(|| anyhow::anyhow!("no group"))?;
                    if !some.include.contains(&node) {
                        some.include.push(node.clone());
                    }
                }
                save_strategy(&strategy)?;
                emit(
                    json,
                    serde_json::json!({"status": "included", "group": group, "node": node}),
                    format!("included {node} in {group}"),
                );
            }
            GroupCmd::Exclude { group, node } => {
                let mut strategy = Strategy::load()?;
                {
                    let some = strategy
                        .group_mut(&group)
                        .ok_or_else(|| anyhow::anyhow!("no group"))?;
                    some.include.retain(|n| n != &node);
                    if !some.exclude.contains(&node) {
                        some.exclude.push(node.clone());
                    }
                }
                save_strategy(&strategy)?;
                emit(
                    json,
                    serde_json::json!({"status": "excluded", "group": group, "node": node}),
                    format!("excluded {node} from {group}"),
                );
            }
        },
        Commands::Rule { cmd } => match cmd {
            RuleCmd::List => {
                let rule_sets = Strategy::load()?.rule_sets;
                if json {
                    println!("{}", serde_json::json!({"rules": rule_sets}));
                } else {
                    for set in rule_sets {
                        println!(
                            "{}\t{}\t{} matchers\t{}",
                            set.name,
                            set.via,
                            set.matchers.len(),
                            set.id
                        );
                        for matcher in set.matchers {
                            println!("  {}\t{}", matcher.kind_label(), matcher.display_value());
                        }
                    }
                }
            }
            RuleCmd::Add {
                name,
                app,
                domain,
                suffix,
                keyword,
                cidr,
                via,
            } => {
                let mut matchers = Vec::new();
                for (kind, raw) in [
                    ("app", app),
                    ("domain", domain),
                    ("suffix", suffix),
                    ("keyword", keyword),
                    ("cidr", cidr),
                ] {
                    for value in strategy::parse_matcher_list(&raw) {
                        let matcher = if kind == "suffix" {
                            Matcher::suffix(value)
                        } else {
                            Matcher {
                                kind: kind.into(),
                                value,
                            }
                        };
                        matcher.validate()?;
                        if !matchers
                            .iter()
                            .any(|existing: &Matcher| existing.same_as(&matcher))
                        {
                            matchers.push(matcher);
                        }
                    }
                }
                let first = matchers
                    .first()
                    .context("need --app, --domain, --suffix, --keyword, or --cidr")?;
                let name = name
                    .filter(|name| !name.trim().is_empty())
                    .map(|name| name.trim().to_string())
                    .unwrap_or_else(|| first.display_value());
                let mut strategy = Strategy::load()?;
                if strategy
                    .rule_sets
                    .iter()
                    .any(|set| set.name.eq_ignore_ascii_case(&name))
                {
                    bail!("duplicate rule name: {name}; edit the existing rule instead");
                }
                let set = strategy.add_rule_set(strategy::RuleSet {
                    id: uuid::Uuid::new_v4().to_string(),
                    name,
                    via: via.trim().to_string(),
                    dns_ipv4_only: false,
                    matchers,
                });
                let value = serde_json::json!({"status": "added", "id": set.id, "name": set.name, "via": set.via, "matchers": set.matchers.len(), "applied": false});
                let message = format!(
                    "saved {}\t{}\t{} matchers; apply/connect to activate",
                    set.name,
                    set.via,
                    set.matchers.len()
                );
                save_strategy(&strategy)?;
                emit(json, value, message);
            }
            RuleCmd::Remove { id } => {
                let mut strategy = Strategy::load()?;
                if !strategy.remove_rule(&id) {
                    bail!("rule not found");
                }
                save_strategy(&strategy)?;
                emit(
                    json,
                    serde_json::json!({"status": "removed", "id": id}),
                    format!("removed rule {id}"),
                );
            }
        },
        Commands::Diag { path } => {
            let path = match path {
                Some(path) => path,
                None => myproxy::diag::default_path()?,
            };
            // A report is most useful when status itself fails, so keep going.
            let mut flows = Vec::new();
            // An app from before this request rejects it; plain status still
            // works. Any other failure would only fail again.
            let status = match host_control::request(Request::Diagnose).or_else(|error| {
                if format!("{error:#}").contains("unknown variant") {
                    host_control::request(Request::Status)
                } else {
                    Err(error)
                }
            }) {
                Ok(mut snapshot) => {
                    flows = std::mem::take(&mut snapshot.recent_flows);
                    let mut value = monitor_value(&snapshot);
                    let mut node = serde_json::to_value(myproxy::tailscale::query())?;
                    // The login link enrols this machine in whoever opens it.
                    if node.get("url").is_some_and(|url| !url.is_null()) {
                        node["url"] = "<redacted>".into();
                    }
                    value["tailscale"] = node;
                    // Log paths would put the user name in the report.
                    if let Some(fields) = value.as_object_mut() {
                        fields.remove("app_log");
                        fields.remove("mihomo_log");
                    }
                    value
                }
                Err(error) => serde_json::json!({"error": format!("{error:#}")}),
            };
            myproxy::diag::write(&path, &status, &flows)?;
            emit(
                json,
                serde_json::json!({"path": path.display().to_string()}),
                format!("wrote {}", path.display()),
            );
        }
        Commands::Traffic { cmd } => run_traffic(json, cmd)?,
        Commands::Export { path } => {
            let strategy = Strategy::load()?;
            let path = match path {
                Some(path) => path,
                None => strategy::default_export_path()?,
            };
            strategy::export_to(&strategy, &path)?;
            emit(
                json,
                serde_json::json!({
                    "path": path.display().to_string(),
                    "schema": strategy.schema,
                    "subscriptions": strategy.subscriptions.len(),
                    "groups": strategy.groups.len(),
                    "rules": strategy.rule_sets.len(),
                }),
                format!(
                    "exported {} subscriptions, {} groups, {} rules to {}",
                    strategy.subscriptions.len(),
                    strategy.groups.len(),
                    strategy.rule_sets.len(),
                    path.display()
                ),
            );
        }
        Commands::Import { path } => {
            let pending = strategy::parse_import(&path)?;
            host_control::refuse_unbundled_extension_enable(pending.system_extension)?;
            let outcome = strategy::import_strategy(pending)?;
            emit(
                json,
                serde_json::json!({
                    "path": path.display().to_string(),
                    "backup": outcome.backup.as_ref().map(|backup| backup.display().to_string()),
                    "schema": outcome.strategy.schema,
                    "subscriptions": outcome.strategy.subscriptions.len(),
                    "groups": outcome.strategy.groups.len(),
                    "rules": outcome.strategy.rule_sets.len(),
                    "applied": false,
                }),
                format!(
                    "imported {} subscriptions, {} groups, {} rules{}; apply/connect to activate",
                    outcome.strategy.subscriptions.len(),
                    outcome.strategy.groups.len(),
                    outcome.strategy.rule_sets.len(),
                    outcome
                        .backup
                        .as_ref()
                        .map(|backup| format!("; backup {}", backup.display()))
                        .unwrap_or_default()
                ),
            );
        }
    }
    Ok(())
}

fn adopted_supervisor(strategy: &Strategy) -> std::sync::Arc<Supervisor> {
    let supervisor = Supervisor::shared();
    supervisor.adopt_running(strategy.tun, strategy.system_extension, strategy.mixed_port);
    supervisor
}

fn report_applied(json: bool, snapshot: Snapshot) -> Result<()> {
    let catalog = snapshot
        .catalog
        .as_ref()
        .context("Host omitted the applied catalog")?;
    let extension = &snapshot.extension;
    let extension_warnings = &snapshot.extension_warnings;
    let running = snapshot.runtime.is_some();
    emit(
        json,
        serde_json::json!({
            "status": if running { "core_applied" } else { "prepared" },
            "nodes": catalog.nodes,
            "excluded": catalog.excluded,
            "filter_excluded": catalog.filter_excluded,
            "fetch_failures": catalog.fetch_failures,
            "refresh_warnings": catalog.refresh_warnings,
            "runtime_yaml": paths::runtime_yaml_path()?.display().to_string(),
            "extension_runtime": extension,
            "extension_warnings": extension_warnings,
            "extension_request_cancelled": false,
        }),
        format!(
            "{}: {} nodes, {} excluded; extension {}; DNS {}",
            if running {
                "core applied"
            } else {
                "prepared; core disconnected"
            },
            catalog.nodes,
            catalog.excluded,
            extension.phase_label(),
            extension.dns_label(),
        ),
    );
    if !json {
        for warning in &catalog.refresh_warnings {
            println!("{warning}");
        }
        for warning in extension_warnings {
            println!("warning: {warning}");
        }
    }
    host_control::check_outcome(&snapshot)
}

fn emit(json: bool, value: serde_json::Value, human: impl std::fmt::Display) {
    if json {
        println!("{value}");
    } else {
        println!("{human}");
    }
}

fn monitor_value(snapshot: &Snapshot) -> serde_json::Value {
    let runtime = snapshot.runtime.map(|identity| {
        serde_json::json!({
            "generation": identity.generation,
            "mixed_port": identity.mixed_port,
            "controller_ready": snapshot.controller_ready,
        })
    });
    serde_json::json!({
        "observed_at": unix_millis(),
        "operation": snapshot.operation,
        "core_health": &snapshot.core_health,
        "runtime": runtime,
        "extension_runtime": &snapshot.extension,
        "extension_warnings": &snapshot.extension_warnings,
        "extension_required": snapshot.extension_required,
        "app_log": paths::app_log_path().ok().map(|path| path.display().to_string()),
        "mihomo_log": paths::mihomo_log_path().ok().map(|path| path.display().to_string()),
    })
}

fn emit_monitor(json: bool, snapshot: &Snapshot) {
    let value = monitor_value(snapshot);
    if json {
        println!("{value}");
    } else {
        let health = &snapshot.core_health;
        let extension = &snapshot.extension;
        println!(
            "core={} wanted={} proxy={} failures={} recoveries={} egress={} controller={} | extension={} dns={}{}",
            if health.ready { "ready" } else { "failed" },
            health.wanted,
            if health.proxy_now.is_empty() {
                "-"
            } else {
                &health.proxy_now
            },
            health.consecutive_failures,
            health.recoveries,
            format_egress(health),
            if snapshot.controller_ready { "ready" } else { "down" },
            extension.phase_label(),
            extension.dns_label(),
            health
                .note
                .as_deref()
                .map(|note| format!(" note={note}"))
                .unwrap_or_default(),
        );
        for warning in &snapshot.extension_warnings {
            println!("warning: {warning}");
        }
    }
}

fn format_egress(health: &myproxy::supervisor::CoreHealth) -> String {
    match health.egress_ok {
        Some(true) => health
            .egress_delay_ms
            .map(|delay| format!("ok/{delay}ms"))
            .unwrap_or_else(|| "ok".into()),
        Some(false) => "failed".into(),
        None => "unprobed".into(),
    }
}

fn unix_millis() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis()
        .min(u64::MAX as u128) as u64
}

fn infer_name(_url: &str) -> String {
    // Subscription URLs often end in access tokens; never turn those into names/logs.
    format!(
        "subscription-{}",
        &uuid::Uuid::new_v4().simple().to_string()[..8]
    )
}

fn resolve_traffic_range(
    args: &TrafficRangeArgs,
    default_since: &str,
    now_unix: i64,
) -> Result<TimeRange> {
    let to = match args.to.as_deref() {
        Some(raw) => parse_timestamp(raw, now_unix)?,
        None => now_unix,
    };
    let from = if let Some(raw) = args.from.as_deref() {
        parse_timestamp(raw, now_unix)?
    } else {
        let since_raw = args.since.as_deref().unwrap_or(default_since);
        let secs = parse_duration_secs(since_raw)?;
        to.saturating_sub(secs)
    };
    TimeRange::new(from, to)
}

fn resolve_traffic_filter(args: &TrafficFilterArgs) -> Result<TrafficFilter> {
    let agent = match args.agent.as_deref() {
        Some(raw) => Some(
            AgentKind::from_str_loose(raw)
                .ok_or_else(|| anyhow::anyhow!("unknown agent '{raw}'"))?,
        ),
        None => None,
    };
    let inbound = match args.inbound.as_deref() {
        Some(raw) => Some(
            Inbound::from_str_loose(raw)
                .ok_or_else(|| anyhow::anyhow!("unknown inbound '{raw}' (expected mixed|extension|other)"))?,
        ),
        None => None,
    };
    Ok(TrafficFilter {
        app: args.app.clone(),
        agent,
        non_agent: false,
        host: args.host.clone(),
        chain: args.chain.clone(),
        inbound,
    })
}

fn default_bucket_secs(range: TimeRange) -> i64 {
    let span = range.to.saturating_sub(range.from);
    if span <= 3600 {
        60
    } else if span <= 86_400 {
        300
    } else {
        3600
    }
}

fn run_traffic(json: bool, cmd: TrafficCmd) -> Result<()> {
    let now = now_unix_secs();
    let db_path = paths::traffic_db_path()?;

    match cmd {
        TrafficCmd::Summary {
            range,
            by,
            filter,
            limit,
        } => {
            let group = GroupBy::from_str_loose(&by)?;
            let range = resolve_traffic_range(&range, "24h", now)?;
            let filter = resolve_traffic_filter(&filter)?;
            let Some(reader) = TrafficReader::open(&db_path)? else {
                emit(
                    json,
                    serde_json::json!([]),
                    format!(
                        "no traffic history database yet: {} (start myproxy to record traffic)",
                        db_path.display()
                    ),
                );
                return Ok(());
            };
            let rows = reader.summary(range, group, &filter, limit)?;
            emit(json, serde_json::to_value(&rows)?, format_summary_table(&rows, group));
        }
        TrafficCmd::Timeline {
            range,
            bucket,
            by,
            top,
            filter,
        } => {
            let group = GroupBy::from_str_loose(&by)?;
            let range = resolve_traffic_range(&range, "24h", now)?;
            let bucket_secs = match bucket.as_deref() {
                Some(raw) => parse_duration_secs(raw)?,
                None => default_bucket_secs(range),
            };
            let filter = resolve_traffic_filter(&filter)?;
            let Some(reader) = TrafficReader::open(&db_path)? else {
                emit(
                    json,
                    serde_json::to_value(Timeline::empty(bucket_secs))?,
                    format!(
                        "no traffic history database yet: {} (start myproxy to record traffic)",
                        db_path.display()
                    ),
                );
                return Ok(());
            };
            let timeline = reader.timeline(range, bucket_secs, group, top, &filter)?;
            emit(json, serde_json::to_value(&timeline)?, format_timeline_table(&timeline));
        }
        TrafficCmd::Connections {
            range,
            at,
            filter,
            sort,
            limit,
        } => {
            let range = if let Some(at_raw) = at.as_deref() {
                let ts = parse_timestamp(at_raw, now)?;
                TimeRange::new(ts, ts)?
            } else {
                resolve_traffic_range(&range, "1h", now)?
            };
            let filter = resolve_traffic_filter(&filter)?;
            let sort = ConnectionSort::from_str_loose(&sort)?;
            let Some(reader) = TrafficReader::open(&db_path)? else {
                emit(
                    json,
                    serde_json::json!([]),
                    format!(
                        "no traffic history database yet: {} (start myproxy to record traffic)",
                        db_path.display()
                    ),
                );
                return Ok(());
            };
            let rows = reader.connections(range, &filter, sort, Some(limit))?;
            emit(json, serde_json::to_value(&rows)?, format_connections_table(&rows));
        }
    }
    Ok(())
}

fn format_table(headers: &[&str], rows: &[Vec<String>], right_align: &[bool]) -> String {
    let mut widths: Vec<usize> = headers.iter().map(|h| h.len()).collect();
    for row in rows {
        for (i, cell) in row.iter().enumerate() {
            if i < widths.len() {
                widths[i] = widths[i].max(cell.chars().count());
            }
        }
    }

    let mut out = String::new();
    let format_line = |cols: &[String], widths: &[usize], right: &[bool]| -> String {
        let mut line = String::new();
        for (i, col) in cols.iter().enumerate() {
            if i > 0 {
                line.push_str("  ");
            }
            let w = widths[i];
            let len = col.chars().count();
            let pad = w.saturating_sub(len);
            if *right.get(i).unwrap_or(&false) {
                for _ in 0..pad {
                    line.push(' ');
                }
                line.push_str(col);
            } else {
                line.push_str(col);
                if i + 1 < cols.len() {
                    for _ in 0..pad {
                        line.push(' ');
                    }
                }
            }
        }
        line
    };

    let header_cols: Vec<String> = headers.iter().map(|h| (*h).to_string()).collect();
    out.push_str(&format_line(&header_cols, &widths, right_align));
    for row in rows {
        out.push('\n');
        out.push_str(&format_line(row, &widths, right_align));
    }
    out
}

fn format_summary_table(rows: &[SummaryRow], group: GroupBy) -> String {
    if rows.is_empty() {
        return "no traffic recorded in range".into();
    }
    let primary = match group {
        GroupBy::App => "APP",
        GroupBy::Agent => "AGENT",
        GroupBy::Host => "HOST",
        GroupBy::Chain => "CHAIN",
        GroupBy::Inbound => "INBOUND",
    };
    let show_agent_col = matches!(group, GroupBy::App);
    if show_agent_col {
        let table_rows: Vec<Vec<String>> = rows
            .iter()
            .map(|r| {
                vec![
                    r.label.clone(),
                    r.agent.map(|a| a.as_str().to_string()).unwrap_or_else(|| "-".into()),
                    controller::format_bytes(r.up),
                    controller::format_bytes(r.down),
                    controller::format_bytes(r.total_bytes()),
                    r.connections.to_string(),
                ]
            })
            .collect();
        format_table(
            &[primary, "AGENT", "UP", "DOWN", "TOTAL", "CONNS"],
            &table_rows,
            &[false, false, true, true, true, true],
        )
    } else {
        let table_rows: Vec<Vec<String>> = rows
            .iter()
            .map(|r| {
                vec![
                    r.label.clone(),
                    controller::format_bytes(r.up),
                    controller::format_bytes(r.down),
                    controller::format_bytes(r.total_bytes()),
                    r.connections.to_string(),
                ]
            })
            .collect();
        format_table(
            &[primary, "UP", "DOWN", "TOTAL", "CONNS"],
            &table_rows,
            &[false, true, true, true, true],
        )
    }
}

fn format_timeline_table(tl: &Timeline) -> String {
    if tl.buckets.is_empty() {
        return "no traffic buckets in range".into();
    }
    let mut table_rows: Vec<Vec<String>> = Vec::new();
    for (idx, &ts) in tl.buckets.iter().enumerate() {
        let mut up = 0u64;
        let mut down = 0u64;
        let mut top_parts: Vec<(u64, &str)> = Vec::new();
        for s in &tl.series {
            if let Some(pt) = s.points.get(idx) {
                let sum = pt.up.saturating_add(pt.down);
                if sum > 0 {
                    up = up.saturating_add(pt.up);
                    down = down.saturating_add(pt.down);
                    top_parts.push((sum, s.label.as_str()));
                }
            }
        }
        let unattr = tl.unattributed.get(idx).copied().unwrap_or(myproxy::traffic::model::TimelinePoint {
            ts,
            up: 0,
            down: 0,
        });
        let unattr_total = unattr.up.saturating_add(unattr.down);
        if up == 0 && down == 0 && unattr_total == 0 {
            continue;
        }
        top_parts.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(b.1)));
        let breakdown = top_parts
            .into_iter()
            .take(3)
            .map(|(b, label)| format!("{label}={}", controller::format_bytes(b)))
            .collect::<Vec<_>>()
            .join(", ");
        table_rows.push(vec![
            format_short_utc(ts),
            controller::format_bytes(up),
            controller::format_bytes(down),
            controller::format_bytes(unattr_total),
            if breakdown.is_empty() { "-".into() } else { breakdown },
        ]);
    }
    if table_rows.is_empty() {
        return "no traffic recorded in range".into();
    }
    format_table(
        &["BUCKET", "UP", "DOWN", "UNATTR", "TOP"],
        &table_rows,
        &[false, true, true, true, false],
    )
}

fn format_connections_table(rows: &[ConnectionRecord]) -> String {
    if rows.is_empty() {
        return "no connections recorded in range".into();
    }
    let table_rows: Vec<Vec<String>> = rows
        .iter()
        .map(|r| {
            let end = match r.ended_at {
                Some(ts) => format_short_utc(ts),
                None => "active".into(),
            };
            vec![
                format_short_utc(r.started_at),
                end,
                r.app_label.clone(),
                r.dest.clone(),
                r.inbound.as_str().to_string(),
                r.chain.clone(),
                controller::format_bytes(r.up),
                controller::format_bytes(r.down),
                controller::format_bytes(r.total_bytes()),
            ]
        })
        .collect();
    format_table(
        &["START", "END", "APP", "DEST", "INBOUND", "CHAIN", "UP", "DOWN", "TOTAL"],
        &table_rows,
        &[false, false, false, false, false, false, true, true, true],
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_traffic_cli_subcommands() {
        let c1 = Cli::try_parse_from([
            "myproxyctl",
            "--json",
            "traffic",
            "summary",
            "--since",
            "24h",
            "--by",
            "agent",
            "--limit",
            "10",
        ])
        .unwrap();
        assert!(c1.json);
        match c1.command {
            Commands::Traffic {
                cmd: TrafficCmd::Summary { by, limit, .. },
            } => {
                assert_eq!(by, "agent");
                assert_eq!(limit, Some(10));
            }
            _ => panic!("expected traffic summary"),
        }

        let c2 = Cli::try_parse_from([
            "myproxyctl",
            "traffic",
            "timeline",
            "--since",
            "6h",
            "--bucket",
            "5m",
            "--top",
            "3",
        ])
        .unwrap();
        match c2.command {
            Commands::Traffic {
                cmd: TrafficCmd::Timeline { bucket, top, .. },
            } => {
                assert_eq!(bucket.as_deref(), Some("5m"));
                assert_eq!(top, 3);
            }
            _ => panic!("expected traffic timeline"),
        }

        let c3 = Cli::try_parse_from([
            "myproxyctl",
            "traffic",
            "connections",
            "--at",
            "2026-12-25T15:00:00Z",
            "--agent",
            "claude",
            "--limit",
            "20",
        ])
        .unwrap();
        match c3.command {
            Commands::Traffic {
                cmd: TrafficCmd::Connections { at, filter, limit, .. },
            } => {
                assert_eq!(at.as_deref(), Some("2026-12-25T15:00:00Z"));
                assert_eq!(filter.agent.as_deref(), Some("claude"));
                assert_eq!(limit, 20);
            }
            _ => panic!("expected traffic connections"),
        }
    }
}
