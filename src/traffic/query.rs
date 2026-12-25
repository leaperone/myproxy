//! Read-only analytical queries (`summary`, `timeline`, `connections`) over `traffic.sqlite3`.

use std::collections::HashMap;

use anyhow::{bail, Context, Result};
use rusqlite::{params_from_iter, types::Value, Connection};

use crate::traffic::model::{
    floor_div, floor_minute, AgentKind, ConnectionRecord, ConnectionSort, GroupBy, Inbound,
    SummaryRow, TimeRange, Timeline, TimelinePoint, TimelineSeries, TrafficFilter,
};

struct GroupMeta {
    label: String,
    agent: Option<AgentKind>,
}

/// Aggregates bytes and overlapping connection counts over `range` grouped by `group`.
pub fn summary(
    conn: &Connection,
    range: TimeRange,
    group: GroupBy,
    filter: &TrafficFilter,
    limit: Option<usize>,
) -> Result<Vec<SummaryRow>> {
    if range.to < range.from {
        bail!("invalid time range: to < from");
    }
    let from_min = floor_minute(range.from);
    let to_min = floor_minute(range.to);

    let (key_expr, label_expr, agent_expr) = bucket_group_exprs(group, "b");
    let mut sql = format!(
        "SELECT {key_expr} AS grp_key,
                {label_expr} AS grp_label,
                {agent_expr} AS grp_agent,
                COALESCE(SUM(b.up), 0) AS sum_up,
                COALESCE(SUM(b.down), 0) AS sum_down
         FROM traffic_bucket b
         LEFT JOIN apps a ON a.app = b.app
         WHERE b.minute >= ? AND b.minute <= ?"
    );
    let mut bind: Vec<Value> = vec![Value::Integer(from_min), Value::Integer(to_min)];
    append_filter_clauses(&mut sql, &mut bind, "b", filter);
    sql.push_str(" GROUP BY grp_key ORDER BY (sum_up + sum_down) DESC, grp_key ASC");

    let mut stmt = conn.prepare(&sql).context("prepare summary query")?;
    let mut rows: Vec<SummaryRow> = stmt
        .query_map(params_from_iter(bind.iter()), |row| {
            let key: String = row.get(0)?;
            let raw_label: String = row.get(1)?;
            let raw_agent: Option<String> = row.get(2)?;
            let up: i64 = row.get(3)?;
            let down: i64 = row.get(4)?;
            let agent = raw_agent.as_deref().and_then(AgentKind::from_str_loose);
            let label = format_group_label(group, &key, &raw_label, agent);
            Ok(SummaryRow {
                key,
                label,
                agent,
                up: up.max(0) as u64,
                down: down.max(0) as u64,
                connections: 0,
            })
        })?
        .collect::<std::result::Result<Vec<_>, _>>()?;

    if !rows.is_empty() {
        let conn_counts = query_connection_counts(conn, range, group, filter)?;
        for row in &mut rows {
            if let Some(&count) = conn_counts.get(&row.key) {
                row.connections = count;
            }
        }
    }

    if let Some(lim) = limit {
        rows.truncate(lim);
    }
    Ok(rows)
}

/// Builds a bucket-aligned timeline with up to `top_n` series, an optional `"other"`
/// remainder series, and per-bucket `unattributed = traffic_total - Σbuckets` clamped ≥ 0.
pub fn timeline(
    conn: &Connection,
    range: TimeRange,
    bucket_secs: i64,
    group: GroupBy,
    top_n: usize,
    filter: &TrafficFilter,
) -> Result<Timeline> {
    if range.to < range.from {
        bail!("invalid time range: to < from");
    }
    if bucket_secs < 60 {
        bail!("bucket_secs must be at least 60 seconds (got {bucket_secs})");
    }

    let start_bucket = floor_div(range.from, bucket_secs);
    let end_bucket = floor_div(range.to, bucket_secs);
    let bucket_count = ((end_bucket - start_bucket) / bucket_secs + 1) as usize;
    let mut buckets = Vec::with_capacity(bucket_count);
    let mut bucket_index: HashMap<i64, usize> = HashMap::with_capacity(bucket_count);
    let mut cur = start_bucket;
    while cur <= end_bucket {
        bucket_index.insert(cur, buckets.len());
        buckets.push(cur);
        cur += bucket_secs;
    }

    let query_end_exclusive = end_bucket + bucket_secs;
    let (key_expr, label_expr, agent_expr) = bucket_group_exprs(group, "b");
    let mut sql = format!(
        "SELECT (b.minute / ?) * ? AS bucket_ts,
                {key_expr} AS grp_key,
                {label_expr} AS grp_label,
                {agent_expr} AS grp_agent,
                COALESCE(SUM(b.up), 0) AS sum_up,
                COALESCE(SUM(b.down), 0) AS sum_down
         FROM traffic_bucket b
         LEFT JOIN apps a ON a.app = b.app
         WHERE b.minute >= ? AND b.minute < ?"
    );
    let mut bind: Vec<Value> = vec![
        Value::Integer(bucket_secs),
        Value::Integer(bucket_secs),
        Value::Integer(start_bucket),
        Value::Integer(query_end_exclusive),
    ];
    append_filter_clauses(&mut sql, &mut bind, "b", filter);
    sql.push_str(" GROUP BY bucket_ts, grp_key");

    let mut per_key_points: HashMap<String, Vec<(u64, u64)>> = HashMap::new();
    let mut per_key_totals: HashMap<String, (u64, u64)> = HashMap::new();
    let mut per_key_meta: HashMap<String, GroupMeta> = HashMap::new();

    {
        let mut stmt = conn.prepare(&sql).context("prepare timeline query")?;
        let mut rows = stmt.query(params_from_iter(bind.iter()))?;
        while let Some(row) = rows.next()? {
            let ts: i64 = row.get(0)?;
            let Some(&idx) = bucket_index.get(&ts) else {
                continue;
            };
            let key: String = row.get(1)?;
            let raw_label: String = row.get(2)?;
            let raw_agent: Option<String> = row.get(3)?;
            let up = row.get::<_, i64>(4)?.max(0) as u64;
            let down = row.get::<_, i64>(5)?.max(0) as u64;

            let agent = raw_agent.as_deref().and_then(AgentKind::from_str_loose);
            per_key_meta.entry(key.clone()).or_insert_with(|| GroupMeta {
                label: format_group_label(group, &key, &raw_label, agent),
                agent,
            });
            let pts = per_key_points
                .entry(key.clone())
                .or_insert_with(|| vec![(0u64, 0u64); buckets.len()]);
            pts[idx].0 = pts[idx].0.saturating_add(up);
            pts[idx].1 = pts[idx].1.saturating_add(down);

            let tot = per_key_totals.entry(key).or_insert((0, 0));
            tot.0 = tot.0.saturating_add(up);
            tot.1 = tot.1.saturating_add(down);
        }
    }

    let mut ranked: Vec<(String, u64, u64)> = per_key_totals
        .into_iter()
        .map(|(k, (u, d))| (k, u, d))
        .collect();
    ranked.sort_by(|a, b| {
        b.1.saturating_add(b.2)
            .cmp(&a.1.saturating_add(a.2))
            .then_with(|| a.0.cmp(&b.0))
    });

    let mut series: Vec<TimelineSeries> = Vec::with_capacity(ranked.len().min(top_n) + 1);
    let mut other_pts = vec![(0u64, 0u64); buckets.len()];
    let mut other_up = 0u64;
    let mut other_down = 0u64;
    let mut has_other = false;

    for (rank, (key, total_up, total_down)) in ranked.into_iter().enumerate() {
        let pts = per_key_points.remove(&key).unwrap_or_default();
        if rank < top_n {
            let meta = per_key_meta.remove(&key).unwrap_or(GroupMeta {
                label: key.clone(),
                agent: None,
            });
            let points = buckets
                .iter()
                .zip(pts.into_iter())
                .map(|(&ts, (up, down))| TimelinePoint { ts, up, down })
                .collect();
            series.push(TimelineSeries {
                key,
                label: meta.label,
                agent: meta.agent,
                total_up,
                total_down,
                points,
            });
        } else {
            has_other = true;
            other_up = other_up.saturating_add(total_up);
            other_down = other_down.saturating_add(total_down);
            for (slot, (u, d)) in other_pts.iter_mut().zip(pts.into_iter()) {
                slot.0 = slot.0.saturating_add(u);
                slot.1 = slot.1.saturating_add(d);
            }
        }
    }

    if has_other {
        let points = buckets
            .iter()
            .zip(other_pts.into_iter())
            .map(|(&ts, (up, down))| TimelinePoint { ts, up, down })
            .collect();
        series.push(TimelineSeries {
            key: "other".to_string(),
            label: "Other".to_string(),
            agent: None,
            total_up: other_up,
            total_down: other_down,
            points,
        });
    }

    // Unattributed = traffic_total - Σ(all buckets), clamped >= 0.
    // Only meaningful on the unfiltered global view; filtered views report 0.
    let unattributed = if filter.is_empty() {
        compute_unattributed(conn, &buckets, &bucket_index, bucket_secs, start_bucket, query_end_exclusive)?
    } else {
        buckets
            .iter()
            .map(|&ts| TimelinePoint { ts, up: 0, down: 0 })
            .collect()
    };

    Ok(Timeline {
        bucket_secs,
        buckets,
        series,
        unattributed,
    })
}

/// Returns connections overlapping `[range.from, range.to]`, filtered and ordered.
pub fn connections(
    conn: &Connection,
    range: TimeRange,
    filter: &TrafficFilter,
    sort: ConnectionSort,
    limit: Option<usize>,
) -> Result<Vec<ConnectionRecord>> {
    if range.to < range.from {
        bail!("invalid time range: to < from");
    }

    let mut sql = String::from(
        "SELECT c.id,
                c.app,
                COALESCE(a.label, c.app) AS app_label,
                a.agent,
                c.host,
                c.dest,
                c.network,
                c.chain,
                c.rule,
                c.inbound,
                c.started_at,
                c.ended_at,
                c.up,
                c.down
         FROM connections c
         LEFT JOIN apps a ON a.app = c.app
         WHERE c.started_at <= ? AND (c.ended_at IS NULL OR c.ended_at >= ?)",
    );
    let mut bind: Vec<Value> = vec![Value::Integer(range.to), Value::Integer(range.from)];
    append_filter_clauses(&mut sql, &mut bind, "c", filter);

    match sort {
        ConnectionSort::BytesDesc => {
            sql.push_str(" ORDER BY (c.up + c.down) DESC, c.started_at DESC, c.id ASC");
        }
        ConnectionSort::StartedDesc => {
            sql.push_str(" ORDER BY c.started_at DESC, (c.up + c.down) DESC, c.id ASC");
        }
    }
    if let Some(lim) = limit {
        sql.push_str(" LIMIT ?");
        bind.push(Value::Integer(lim as i64));
    }

    let mut stmt = conn.prepare(&sql).context("prepare connections query")?;
    let rows = stmt
        .query_map(params_from_iter(bind.iter()), |row| {
            let raw_agent: Option<String> = row.get(3)?;
            let raw_inbound: String = row.get(9)?;
            let up: i64 = row.get(12)?;
            let down: i64 = row.get(13)?;
            Ok(ConnectionRecord {
                id: row.get(0)?,
                app: row.get(1)?,
                app_label: row.get(2)?,
                agent: raw_agent.as_deref().and_then(AgentKind::from_str_loose),
                host: row.get(4)?,
                dest: row.get(5)?,
                network: row.get(6)?,
                chain: row.get(7)?,
                rule: row.get(8)?,
                inbound: Inbound::from_str_loose(&raw_inbound).unwrap_or(Inbound::Other),
                started_at: row.get(10)?,
                ended_at: row.get(11)?,
                up: up.max(0) as u64,
                down: down.max(0) as u64,
            })
        })?
        .collect::<std::result::Result<Vec<_>, _>>()?;
    Ok(rows)
}

fn compute_unattributed(
    conn: &Connection,
    buckets: &[i64],
    bucket_index: &HashMap<i64, usize>,
    bucket_secs: i64,
    start_bucket: i64,
    end_exclusive: i64,
) -> Result<Vec<TimelinePoint>> {
    let mut totals = vec![(0u64, 0u64); buckets.len()];
    let mut attributed = vec![(0u64, 0u64); buckets.len()];

    {
        let mut stmt = conn.prepare(
            "SELECT (minute / ?1) * ?1 AS bucket_ts,
                    COALESCE(SUM(up), 0),
                    COALESCE(SUM(down), 0)
             FROM traffic_total
             WHERE minute >= ?2 AND minute < ?3
             GROUP BY bucket_ts",
        )?;
        let mut rows = stmt.query(rusqlite::params![bucket_secs, start_bucket, end_exclusive])?;
        while let Some(row) = rows.next()? {
            let ts: i64 = row.get(0)?;
            if let Some(&idx) = bucket_index.get(&ts) {
                totals[idx].0 = row.get::<_, i64>(1)?.max(0) as u64;
                totals[idx].1 = row.get::<_, i64>(2)?.max(0) as u64;
            }
        }
    }

    {
        let mut stmt = conn.prepare(
            "SELECT (minute / ?1) * ?1 AS bucket_ts,
                    COALESCE(SUM(up), 0),
                    COALESCE(SUM(down), 0)
             FROM traffic_bucket
             WHERE minute >= ?2 AND minute < ?3
             GROUP BY bucket_ts",
        )?;
        let mut rows = stmt.query(rusqlite::params![bucket_secs, start_bucket, end_exclusive])?;
        while let Some(row) = rows.next()? {
            let ts: i64 = row.get(0)?;
            if let Some(&idx) = bucket_index.get(&ts) {
                attributed[idx].0 = row.get::<_, i64>(1)?.max(0) as u64;
                attributed[idx].1 = row.get::<_, i64>(2)?.max(0) as u64;
            }
        }
    }

    Ok(buckets
        .iter()
        .enumerate()
        .map(|(i, &ts)| TimelinePoint {
            ts,
            up: totals[i].0.saturating_sub(attributed[i].0),
            down: totals[i].1.saturating_sub(attributed[i].1),
        })
        .collect())
}

fn query_connection_counts(
    conn: &Connection,
    range: TimeRange,
    group: GroupBy,
    filter: &TrafficFilter,
) -> Result<HashMap<String, u64>> {
    let (key_expr, _, _) = bucket_group_exprs(group, "c");
    let mut sql = format!(
        "SELECT {key_expr} AS grp_key, COUNT(*) AS cnt
         FROM connections c
         LEFT JOIN apps a ON a.app = c.app
         WHERE c.started_at <= ? AND (c.ended_at IS NULL OR c.ended_at >= ?)"
    );
    let mut bind: Vec<Value> = vec![Value::Integer(range.to), Value::Integer(range.from)];
    append_filter_clauses(&mut sql, &mut bind, "c", filter);
    sql.push_str(" GROUP BY grp_key");

    let mut stmt = conn.prepare(&sql).context("prepare connection count query")?;
    let mut rows = stmt.query(params_from_iter(bind.iter()))?;
    let mut out = HashMap::new();
    while let Some(row) = rows.next()? {
        let key: String = row.get(0)?;
        let count: i64 = row.get(1)?;
        out.insert(key, count.max(0) as u64);
    }
    Ok(out)
}

fn bucket_group_exprs(group: GroupBy, table: &str) -> (String, String, &'static str) {
    match group {
        GroupBy::App => (
            format!("{table}.app"),
            format!("COALESCE(a.label, {table}.app)"),
            "a.agent",
        ),
        GroupBy::Agent => (
            "COALESCE(a.agent, 'none')".to_string(),
            "COALESCE(a.agent, 'none')".to_string(),
            "a.agent",
        ),
        GroupBy::Host => (
            format!("{table}.host"),
            format!("{table}.host"),
            "NULL",
        ),
        GroupBy::Chain => (
            format!("{table}.chain"),
            format!("{table}.chain"),
            "NULL",
        ),
        GroupBy::Inbound => (
            format!("{table}.inbound"),
            format!("{table}.inbound"),
            "NULL",
        ),
    }
}

fn format_group_label(
    group: GroupBy,
    key: &str,
    raw_label: &str,
    agent: Option<AgentKind>,
) -> String {
    match group {
        GroupBy::Agent => match agent {
            Some(kind) => kind.label().to_string(),
            None if key == "none" => "Non-agent".to_string(),
            None => raw_label.to_string(),
        },
        _ => raw_label.to_string(),
    }
}

fn append_filter_clauses(
    sql: &mut String,
    bind: &mut Vec<Value>,
    table: &str,
    filter: &TrafficFilter,
) {
    if let Some(app) = filter.app.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        sql.push_str(&format!(
            " AND ({table}.app = ? OR LOWER(COALESCE(a.label, {table}.app)) = LOWER(?))"
        ));
        bind.push(Value::Text(app.to_string()));
        bind.push(Value::Text(app.to_string()));
    }
    if let Some(agent) = filter.agent {
        sql.push_str(" AND a.agent = ?");
        bind.push(Value::Text(agent.as_str().to_string()));
    } else if filter.non_agent {
        sql.push_str(" AND a.agent IS NULL");
    }
    if let Some(host) = filter.host.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        let host_lc = host.to_ascii_lowercase();
        if let Some(suffix) = host_lc
            .strip_prefix("*.")
            .or_else(|| host_lc.strip_prefix('.'))
        {
            sql.push_str(&format!(
                " AND (LOWER({table}.host) = ? OR LOWER({table}.host) LIKE ?)"
            ));
            bind.push(Value::Text(suffix.to_string()));
            bind.push(Value::Text(format!("%.{}", suffix)));
        } else {
            sql.push_str(&format!(" AND LOWER({table}.host) = ?"));
            bind.push(Value::Text(host_lc));
        }
    }
    if let Some(chain) = filter.chain.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        sql.push_str(&format!(" AND LOWER({table}.chain) = LOWER(?)"));
        bind.push(Value::Text(chain.to_string()));
    }
    if let Some(inbound) = filter.inbound {
        sql.push_str(&format!(" AND {table}.inbound = ?"));
        bind.push(Value::Text(inbound.as_str().to_string()));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::traffic::model::AppIdentity;
    use crate::traffic::store::{BucketDelta, ConnectionUpsert, TickWrite, TrafficStore};

    fn seeded_store() -> (TrafficStore, std::path::PathBuf, i64) {
        let path = std::env::temp_dir().join(format!(
            "myproxy-traffic-query-{}-{}.sqlite3",
            std::process::id(),
            uuid::Uuid::new_v4().simple()
        ));
        let mut store = TrafficStore::open_writer(&path).unwrap();
        let base = 1_735_142_400i64; // exact hour boundary (divisible by 3600)

        let claude = AppIdentity {
            key: "/Users/alice/.local/share/claude".into(),
            label: "claude".into(),
            path: "/Users/alice/.local/share/claude".into(),
            agent: Some(AgentKind::Claude),
        };
        let codex = AppIdentity {
            key: "node:@openai/codex".into(),
            label: "@openai/codex".into(),
            path: "/opt/homebrew/lib/node_modules/@openai/codex/bin/codex.js".into(),
            agent: Some(AgentKind::Codex),
        };
        let safari = AppIdentity {
            key: "/Applications/Safari.app".into(),
            label: "Safari".into(),
            path: "/Applications/Safari.app".into(),
            agent: None,
        };

        // Minute 0: claude + codex + unattributed gap (total > sum of buckets)
        store
            .record_tick(&TickWrite {
                minute: base,
                now_unix: base + 10,
                bucket_deltas: vec![
                    BucketDelta {
                        app: claude.key.clone(),
                        host: "api.anthropic.com".into(),
                        chain: "PROXY → JP".into(),
                        inbound: Inbound::Mixed,
                        up: 1000,
                        down: 4000,
                    },
                    BucketDelta {
                        app: codex.key.clone(),
                        host: "api.openai.com".into(),
                        chain: "PROXY → US".into(),
                        inbound: Inbound::Mixed,
                        up: 500,
                        down: 1500,
                    },
                ],
                total_up_delta: 1800,   // +300 unattributed
                total_down_delta: 6000, // +500 unattributed
                apps: vec![claude.clone(), codex.clone()],
                upserts: vec![
                    ConnectionUpsert {
                        id: "c1".into(),
                        app: claude.key.clone(),
                        host: "api.anthropic.com".into(),
                        dest: "api.anthropic.com:443".into(),
                        network: "TCP".into(),
                        chain: "PROXY → JP".into(),
                        rule: "MATCH".into(),
                        inbound: Inbound::Mixed,
                        started_at: base + 2,
                        ended_at: Some(base + 50),
                        up: 1000,
                        down: 4000,
                    },
                    ConnectionUpsert {
                        id: "c2".into(),
                        app: codex.key.clone(),
                        host: "api.openai.com".into(),
                        dest: "api.openai.com:443".into(),
                        network: "TCP".into(),
                        chain: "PROXY → US".into(),
                        rule: "MATCH".into(),
                        inbound: Inbound::Mixed,
                        started_at: base + 5,
                        ended_at: Some(base + 300),
                        up: 500,
                        down: 1500,
                    },
                ],
                closes: vec![],
            })
            .unwrap();

        // Minute +5m: Safari + total slightly LESS than bucket sum (tests clamping >= 0)
        store
            .record_tick(&TickWrite {
                minute: base + 300,
                now_unix: base + 310,
                bucket_deltas: vec![BucketDelta {
                    app: safari.key.clone(),
                    host: "github.com".into(),
                    chain: "PROXY → HK".into(),
                    inbound: Inbound::Extension,
                    up: 200,
                    down: 800,
                }],
                total_up_delta: 150,
                total_down_delta: 700,
                apps: vec![safari.clone()],
                upserts: vec![ConnectionUpsert {
                    id: "c3".into(),
                    app: safari.key.clone(),
                    host: "github.com".into(),
                    dest: "github.com:443".into(),
                    network: "TCP".into(),
                    chain: "PROXY → HK".into(),
                    rule: "DOMAIN-SUFFIX(github.com)".into(),
                    inbound: Inbound::Extension,
                    started_at: base + 301,
                    ended_at: None,
                    up: 200,
                    down: 800,
                }],
                closes: vec![],
            })
            .unwrap();

        (store, path, base)
    }

    fn cleanup(path: &std::path::Path) {
        let _ = std::fs::remove_file(path);
        let _ = std::fs::remove_file(format!("{}-wal", path.display()));
        let _ = std::fs::remove_file(format!("{}-shm", path.display()));
    }

    #[test]
    fn summary_groups_by_app_agent_host_and_filters() {
        let (store, path, base) = seeded_store();
        let range = TimeRange::new(base, base + 599).unwrap();

        let by_app = summary(store.connection(), range, GroupBy::App, &TrafficFilter::default(), None).unwrap();
        assert_eq!(by_app.len(), 3);
        assert_eq!(by_app[0].label, "claude");
        assert_eq!(by_app[0].total_bytes(), 5000);
        assert_eq!(by_app[0].connections, 1);
        assert_eq!(by_app[1].label, "@openai/codex");
        assert_eq!(by_app[2].label, "Safari");

        let by_agent = summary(store.connection(), range, GroupBy::Agent, &TrafficFilter::default(), None).unwrap();
        assert_eq!(by_agent[0].key, "claude");
        assert_eq!(by_agent[0].agent, Some(AgentKind::Claude));
        assert_eq!(by_agent[1].key, "codex");
        assert_eq!(by_agent[2].key, "none");
        assert_eq!(by_agent[2].agent, None);

        let filtered = summary(
            store.connection(),
            range,
            GroupBy::Host,
            &TrafficFilter {
                agent: Some(AgentKind::Codex),
                ..TrafficFilter::default()
            },
            None,
        )
        .unwrap();
        assert_eq!(filtered.len(), 1);
        assert_eq!(filtered[0].key, "api.openai.com");

        let non_agent_only = summary(
            store.connection(),
            range,
            GroupBy::App,
            &TrafficFilter {
                non_agent: true,
                ..TrafficFilter::default()
            },
            None,
        )
        .unwrap();
        assert_eq!(non_agent_only.len(), 1);
        assert_eq!(non_agent_only[0].label, "Safari");

        cleanup(&path);
    }

    #[test]
    fn timeline_computes_top_n_other_and_clamped_unattributed() {
        let (store, path, base) = seeded_store();
        let range = TimeRange::new(base, base + 599).unwrap();

        let tl = timeline(
            store.connection(),
            range,
            300,
            GroupBy::App,
            2,
            &TrafficFilter::default(),
        )
        .unwrap();
        assert_eq!(tl.buckets, vec![base, base + 300]);
        // Top 2 (claude, codex) + "other" (Safari)
        assert_eq!(tl.series.len(), 3);
        assert_eq!(tl.series[0].label, "claude");
        assert_eq!(tl.series[1].label, "@openai/codex");
        assert_eq!(tl.series[2].key, "other");
        assert_eq!(tl.series[2].total_up, 200);
        assert_eq!(tl.series[2].total_down, 800);

        // Bucket 0: 1800-1500=300 up, 6000-5500=500 down.
        // Bucket 1: total < bucket -> clamped to 0.
        assert_eq!(tl.unattributed[0], TimelinePoint { ts: base, up: 300, down: 500 });
        assert_eq!(tl.unattributed[1], TimelinePoint { ts: base + 300, up: 0, down: 0 });

        cleanup(&path);
    }

    #[test]
    fn connections_returns_overlapping_window_for_replay() {
        let (store, path, base) = seeded_store();

        // At base+100: c1 ended at base+50, c2 spans [base+5, base+300], c3 starts at base+301.
        let at_100 = connections(
            store.connection(),
            TimeRange::new(base + 100, base + 100).unwrap(),
            &TrafficFilter::default(),
            ConnectionSort::BytesDesc,
            Some(50),
        )
        .unwrap();
        assert_eq!(at_100.len(), 1);
        assert_eq!(at_100[0].id, "c2");

        // At base+350: c3 has ended_at = NULL (still active).
        let at_350 = connections(
            store.connection(),
            TimeRange::new(base + 350, base + 350).unwrap(),
            &TrafficFilter::default(),
            ConnectionSort::BytesDesc,
            Some(50),
        )
        .unwrap();
        assert_eq!(at_350.len(), 1);
        assert_eq!(at_350[0].id, "c3");

        cleanup(&path);
    }
}
