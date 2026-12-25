//! SQLite WAL persistence for per-minute traffic buckets, totals, apps, and connections.

use std::collections::HashSet;
use std::fs;
use std::path::Path;
use std::time::Duration;

use anyhow::{bail, Context, Result};
use rusqlite::{params, Connection, OpenFlags};

use crate::paths;
use crate::traffic::model::{
    AppIdentity, ConnectionRecord, ConnectionSort, GroupBy, Inbound, SummaryRow, TimeRange,
    Timeline, TrafficFilter,
};
use crate::traffic::query;

pub const SCHEMA_VERSION: i32 = 1;
pub const BUCKET_RETENTION_SECS: i64 = 90 * 86_400;
pub const CONNECTION_RETENTION_SECS: i64 = 14 * 86_400;
pub const PRUNE_INTERVAL_SECS: i64 = 3600;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BucketDelta {
    pub app: String,
    pub host: String,
    pub chain: String,
    pub inbound: Inbound,
    pub up: u64,
    pub down: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConnectionUpsert {
    pub id: String,
    pub app: String,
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

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConnectionClose {
    pub id: String,
    pub ended_at: i64,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TickWrite {
    pub minute: i64,
    pub now_unix: i64,
    pub bucket_deltas: Vec<BucketDelta>,
    pub total_up_delta: u64,
    pub total_down_delta: u64,
    pub apps: Vec<AppIdentity>,
    pub upserts: Vec<ConnectionUpsert>,
    pub closes: Vec<ConnectionClose>,
}

impl TickWrite {
    pub fn is_empty(&self) -> bool {
        self.bucket_deltas.is_empty()
            && self.total_up_delta == 0
            && self.total_down_delta == 0
            && self.apps.is_empty()
            && self.upserts.is_empty()
            && self.closes.is_empty()
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PruneStats {
    pub buckets_deleted: usize,
    pub totals_deleted: usize,
    pub connections_deleted: usize,
    pub apps_deleted: usize,
}

/// Single-writer handle owned by the Host background collector thread.
pub struct TrafficStore {
    conn: Connection,
    last_prune_unix: Option<i64>,
}

impl TrafficStore {
    pub fn open_default_writer() -> Result<Self> {
        let path = paths::traffic_db_path()?;
        Self::open_writer(&path)
    }

    pub fn open_writer(path: &Path) -> Result<Self> {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)
                .with_context(|| format!("create traffic db dir {}", parent.display()))?;
        }
        ensure_private_file(path)?;

        let mut conn = Connection::open_with_flags(
            path,
            OpenFlags::SQLITE_OPEN_READ_WRITE
                | OpenFlags::SQLITE_OPEN_CREATE
                | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )
        .with_context(|| format!("open traffic sqlite writer {}", path.display()))?;

        conn.busy_timeout(Duration::from_millis(5000))
            .context("set sqlite writer busy_timeout")?;
        conn.pragma_update(None, "journal_mode", "WAL")
            .context("enable sqlite WAL mode")?;
        conn.pragma_update(None, "synchronous", "NORMAL")
            .context("set sqlite synchronous=NORMAL")?;
        conn.pragma_update(None, "temp_store", "MEMORY")
            .context("set sqlite temp_store=MEMORY")?;

        ensure_schema(&mut conn)?;
        harden_permissions(path);

        Ok(Self {
            conn,
            last_prune_unix: None,
        })
    }

    pub fn connection(&self) -> &Connection {
        &self.conn
    }

    /// Persists one collector tick atomically inside a single SQLite transaction.
    pub fn record_tick(&mut self, tick: &TickWrite) -> Result<()> {
        if tick.is_empty() {
            return Ok(());
        }
        let tx = self.conn.transaction().context("begin traffic tick tx")?;

        if !tick.apps.is_empty() {
            let mut stmt = tx.prepare_cached(
                "INSERT INTO apps (app, label, path, agent, last_seen)
                 VALUES (?1, ?2, ?3, ?4, ?5)
                 ON CONFLICT(app) DO UPDATE SET
                   label = excluded.label,
                   path = CASE WHEN excluded.path != '' THEN excluded.path ELSE apps.path END,
                   agent = COALESCE(excluded.agent, apps.agent),
                   last_seen = MAX(apps.last_seen, excluded.last_seen)",
            )?;
            for app in &tick.apps {
                stmt.execute(params![
                    app.key,
                    app.label,
                    app.path,
                    app.agent.map(|a| a.as_str()),
                    tick.now_unix,
                ])?;
            }
        }

        if !tick.bucket_deltas.is_empty() {
            let mut stmt = tx.prepare_cached(
                "INSERT INTO traffic_bucket (minute, app, host, chain, inbound, up, down)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
                 ON CONFLICT(minute, app, host, chain, inbound) DO UPDATE SET
                   up = traffic_bucket.up + excluded.up,
                   down = traffic_bucket.down + excluded.down",
            )?;
            for delta in &tick.bucket_deltas {
                if delta.up == 0 && delta.down == 0 {
                    continue;
                }
                stmt.execute(params![
                    tick.minute,
                    delta.app,
                    delta.host,
                    delta.chain,
                    delta.inbound.as_str(),
                    u64_to_i64(delta.up),
                    u64_to_i64(delta.down),
                ])?;
            }
        }

        if tick.total_up_delta > 0 || tick.total_down_delta > 0 {
            let mut stmt = tx.prepare_cached(
                "INSERT INTO traffic_total (minute, up, down)
                 VALUES (?1, ?2, ?3)
                 ON CONFLICT(minute) DO UPDATE SET
                   up = traffic_total.up + excluded.up,
                   down = traffic_total.down + excluded.down",
            )?;
            stmt.execute(params![
                tick.minute,
                u64_to_i64(tick.total_up_delta),
                u64_to_i64(tick.total_down_delta),
            ])?;
        }

        if !tick.upserts.is_empty() {
            let mut stmt = tx.prepare_cached(
                "INSERT INTO connections (id, app, host, dest, network, chain, rule, inbound, started_at, ended_at, up, down)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)
                 ON CONFLICT(id) DO UPDATE SET
                   app = excluded.app,
                   host = excluded.host,
                   dest = excluded.dest,
                   network = excluded.network,
                   chain = excluded.chain,
                   rule = excluded.rule,
                   inbound = excluded.inbound,
                   ended_at = excluded.ended_at,
                   up = MAX(connections.up, excluded.up),
                   down = MAX(connections.down, excluded.down)",
            )?;
            for row in &tick.upserts {
                stmt.execute(params![
                    row.id,
                    row.app,
                    row.host,
                    row.dest,
                    row.network,
                    row.chain,
                    row.rule,
                    row.inbound.as_str(),
                    row.started_at,
                    row.ended_at,
                    u64_to_i64(row.up),
                    u64_to_i64(row.down),
                ])?;
            }
        }

        if !tick.closes.is_empty() {
            let mut stmt = tx.prepare_cached(
                "UPDATE connections SET ended_at = ?2 WHERE id = ?1 AND ended_at IS NULL",
            )?;
            for close in &tick.closes {
                stmt.execute(params![close.id, close.ended_at])?;
            }
        }

        tx.commit().context("commit traffic tick tx")?;
        Ok(())
    }

    pub fn close_connections(&mut self, closes: &[ConnectionClose]) -> Result<()> {
        if closes.is_empty() {
            return Ok(());
        }
        let tx = self.conn.transaction()?;
        {
            let mut stmt = tx.prepare_cached(
                "UPDATE connections SET ended_at = ?2 WHERE id = ?1 AND ended_at IS NULL",
            )?;
            for close in closes {
                stmt.execute(params![close.id, close.ended_at])?;
            }
        }
        tx.commit()?;
        Ok(())
    }

    /// Closes any leftover `ended_at IS NULL` rows from an earlier Host process
    /// that are no longer present in the live mihomo connection set.
    pub fn close_stale_open_connections(
        &mut self,
        active_ids: &HashSet<String>,
        ended_at: i64,
    ) -> Result<usize> {
        let open_ids: Vec<String> = {
            let mut stmt = self
                .conn
                .prepare("SELECT id FROM connections WHERE ended_at IS NULL")?;
            let rows = stmt.query_map([], |row| row.get::<_, String>(0))?;
            rows.collect::<std::result::Result<Vec<_>, _>>()?
        };
        let stale: Vec<ConnectionClose> = open_ids
            .into_iter()
            .filter(|id| !active_ids.contains(id))
            .map(|id| ConnectionClose { id, ended_at })
            .collect();
        let count = stale.len();
        self.close_connections(&stale)?;
        Ok(count)
    }

    /// Runs retention pruning at most once per hour.
    pub fn prune_if_due(&mut self, now_unix: i64) -> Result<Option<PruneStats>> {
        if let Some(last) = self.last_prune_unix {
            if now_unix.saturating_sub(last) < PRUNE_INTERVAL_SECS {
                return Ok(None);
            }
        }
        let stats = self.prune_at(now_unix)?;
        self.last_prune_unix = Some(now_unix);
        Ok(Some(stats))
    }

    /// Deletes expired buckets/totals (> 90d), connections (> 14d), and unreferenced stale apps.
    pub fn prune_at(&mut self, now_unix: i64) -> Result<PruneStats> {
        let bucket_cutoff = now_unix.saturating_sub(BUCKET_RETENTION_SECS);
        let conn_cutoff = now_unix.saturating_sub(CONNECTION_RETENTION_SECS);

        let tx = self.conn.transaction().context("begin traffic prune tx")?;
        let buckets_deleted = tx.execute(
            "DELETE FROM traffic_bucket WHERE minute < ?1",
            params![bucket_cutoff],
        )?;
        let totals_deleted = tx.execute(
            "DELETE FROM traffic_total WHERE minute < ?1",
            params![bucket_cutoff],
        )?;
        let connections_deleted = tx.execute(
            "DELETE FROM connections WHERE COALESCE(ended_at, started_at) < ?1",
            params![conn_cutoff],
        )?;
        let apps_deleted = tx.execute(
            "DELETE FROM apps
             WHERE last_seen < ?1
               AND app NOT IN (SELECT DISTINCT app FROM traffic_bucket)
               AND app NOT IN (SELECT DISTINCT app FROM connections)",
            params![bucket_cutoff],
        )?;
        tx.commit().context("commit traffic prune tx")?;

        Ok(PruneStats {
            buckets_deleted,
            totals_deleted,
            connections_deleted,
            apps_deleted,
        })
    }
}

/// Read-only handle used by `myproxyctl` and GUI queries without touching the Host.
pub struct TrafficReader {
    conn: Connection,
}

impl TrafficReader {
    pub fn open_default() -> Result<Option<Self>> {
        let path = paths::traffic_db_path()?;
        Self::open(&path)
    }

    pub fn open(path: &Path) -> Result<Option<Self>> {
        if !path.exists() {
            return Ok(None);
        }
        let conn = Connection::open_with_flags(
            path,
            OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )
        .with_context(|| format!("open traffic sqlite read-only {}", path.display()))?;
        conn.busy_timeout(Duration::from_millis(3000))
            .context("set sqlite reader busy_timeout")?;
        let _ = conn.pragma_update(None, "query_only", "ON");
        Ok(Some(Self { conn }))
    }

    pub fn connection(&self) -> &Connection {
        &self.conn
    }

    pub fn has_any_data(&self) -> Result<bool> {
        let has: i64 = self
            .conn
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM traffic_bucket LIMIT 1)
                     OR EXISTS(SELECT 1 FROM traffic_total LIMIT 1)
                     OR EXISTS(SELECT 1 FROM connections LIMIT 1)",
                [],
                |row| row.get(0),
            )
            .context("check whether traffic database has any data")?;
        Ok(has != 0)
    }

    pub fn summary(
        &self,
        range: TimeRange,
        group: GroupBy,
        filter: &TrafficFilter,
        limit: Option<usize>,
    ) -> Result<Vec<SummaryRow>> {
        query::summary(&self.conn, range, group, filter, limit)
    }

    pub fn timeline(
        &self,
        range: TimeRange,
        bucket_secs: i64,
        group: GroupBy,
        top_n: usize,
        filter: &TrafficFilter,
    ) -> Result<Timeline> {
        query::timeline(&self.conn, range, bucket_secs, group, top_n, filter)
    }

    pub fn connections(
        &self,
        range: TimeRange,
        filter: &TrafficFilter,
        sort: ConnectionSort,
        limit: Option<usize>,
    ) -> Result<Vec<ConnectionRecord>> {
        query::connections(&self.conn, range, filter, sort, limit)
    }
}

fn ensure_schema(conn: &mut Connection) -> Result<()> {
    let version: i32 = conn
        .pragma_query_value(None, "user_version", |row| row.get(0))
        .context("read sqlite user_version")?;
    if version == SCHEMA_VERSION {
        return Ok(());
    }
    if version > SCHEMA_VERSION {
        bail!(
            "traffic database schema version {version} is newer than supported version {SCHEMA_VERSION}"
        );
    }
    migrate(conn, version)
}

fn migrate(conn: &mut Connection, from_version: i32) -> Result<()> {
    let tx = conn.transaction().context("begin schema migration tx")?;
    if from_version == 0 {
        tx.execute_batch(
            "CREATE TABLE IF NOT EXISTS traffic_bucket (
                 minute  INTEGER NOT NULL,
                 app     TEXT    NOT NULL,
                 host    TEXT    NOT NULL,
                 chain   TEXT    NOT NULL,
                 inbound TEXT    NOT NULL,
                 up      INTEGER NOT NULL,
                 down    INTEGER NOT NULL,
                 PRIMARY KEY (minute, app, host, chain, inbound)
             ) WITHOUT ROWID;

             CREATE INDEX IF NOT EXISTS idx_traffic_bucket_app_minute
                 ON traffic_bucket (app, minute);

             CREATE TABLE IF NOT EXISTS traffic_total (
                 minute  INTEGER PRIMARY KEY,
                 up      INTEGER NOT NULL,
                 down    INTEGER NOT NULL
             );

             CREATE TABLE IF NOT EXISTS apps (
                 app       TEXT    PRIMARY KEY,
                 label     TEXT    NOT NULL,
                 path      TEXT    NOT NULL,
                 agent     TEXT,
                 last_seen INTEGER NOT NULL
             );

             CREATE TABLE IF NOT EXISTS connections (
                 id         TEXT    PRIMARY KEY,
                 app        TEXT    NOT NULL,
                 host       TEXT    NOT NULL,
                 dest       TEXT    NOT NULL,
                 network    TEXT    NOT NULL,
                 chain      TEXT    NOT NULL,
                 rule       TEXT    NOT NULL,
                 inbound    TEXT    NOT NULL,
                 started_at INTEGER NOT NULL,
                 ended_at   INTEGER,
                 up         INTEGER NOT NULL,
                 down       INTEGER NOT NULL
             );

             CREATE INDEX IF NOT EXISTS idx_connections_started_at
                 ON connections (started_at);

             CREATE INDEX IF NOT EXISTS idx_connections_ended_at
                 ON connections (ended_at);

             CREATE INDEX IF NOT EXISTS idx_connections_app_started
                 ON connections (app, started_at);",
        )
        .context("create traffic v1 schema")?;
    }
    tx.pragma_update(None, "user_version", SCHEMA_VERSION)
        .context("update sqlite user_version")?;
    tx.commit().context("commit schema migration tx")?;
    Ok(())
}

fn ensure_private_file(path: &Path) -> Result<()> {
    if !path.exists() {
        let mut opts = fs::OpenOptions::new();
        opts.create_new(true).write(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        match opts.open(path) {
            Ok(_) => {}
            Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(err) => {
                return Err(err).with_context(|| format!("create private file {}", path.display()))
            }
        }
    }
    Ok(())
}

fn harden_permissions(path: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let perms = fs::Permissions::from_mode(0o600);
        let _ = fs::set_permissions(path, perms.clone());
        if let Some(base) = path.to_str() {
            for suffix in ["-wal", "-shm"] {
                let sidecar = std::path::PathBuf::from(format!("{base}{suffix}"));
                if sidecar.exists() {
                    let _ = fs::set_permissions(&sidecar, perms.clone());
                }
            }
        }
    }
    #[cfg(not(unix))]
    {
        let _ = path;
    }
}

fn u64_to_i64(value: u64) -> i64 {
    value.min(i64::MAX as u64) as i64
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::traffic::model::AgentKind;

    fn temp_db_path(name: &str) -> std::path::PathBuf {
        std::env::temp_dir().join(format!(
            "myproxy-traffic-test-{name}-{}-{}.sqlite3",
            std::process::id(),
            uuid::Uuid::new_v4().simple()
        ))
    }

    #[test]
    fn writer_creates_0600_wal_schema_and_prunes_by_retention() {
        let path = temp_db_path("store-roundtrip");
        let mut store = TrafficStore::open_writer(&path).expect("open writer");

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }

        let journal: String = store
            .connection()
            .pragma_query_value(None, "journal_mode", |r| r.get(0))
            .unwrap();
        assert_eq!(journal.to_ascii_lowercase(), "wal");

        let version: i32 = store
            .connection()
            .pragma_query_value(None, "user_version", |r| r.get(0))
            .unwrap();
        assert_eq!(version, SCHEMA_VERSION);

        let now = 1_800_000_000i64;
        let old_bucket_min = now - BUCKET_RETENTION_SECS - 120;
        let recent_min = (now / 60) * 60;
        let old_conn_ts = now - CONNECTION_RETENTION_SECS - 60;

        let claude = AppIdentity {
            key: "/Users/alice/.local/share/claude".into(),
            label: "claude".into(),
            path: "/Users/alice/.local/share/claude".into(),
            agent: Some(AgentKind::Claude),
        };

        store
            .record_tick(&TickWrite {
                minute: old_bucket_min,
                now_unix: old_bucket_min,
                bucket_deltas: vec![BucketDelta {
                    app: claude.key.clone(),
                    host: "api.anthropic.com".into(),
                    chain: "PROXY → JP".into(),
                    inbound: Inbound::Mixed,
                    up: 100,
                    down: 200,
                }],
                total_up_delta: 150,
                total_down_delta: 250,
                apps: vec![claude.clone()],
                upserts: vec![ConnectionUpsert {
                    id: "old-conn".into(),
                    app: claude.key.clone(),
                    host: "api.anthropic.com".into(),
                    dest: "api.anthropic.com:443".into(),
                    network: "TCP".into(),
                    chain: "PROXY → JP".into(),
                    rule: "MATCH".into(),
                    inbound: Inbound::Mixed,
                    started_at: old_conn_ts - 10,
                    ended_at: Some(old_conn_ts),
                    up: 100,
                    down: 200,
                }],
                closes: vec![],
            })
            .unwrap();

        store
            .record_tick(&TickWrite {
                minute: recent_min,
                now_unix: now,
                bucket_deltas: vec![BucketDelta {
                    app: claude.key.clone(),
                    host: "api.anthropic.com".into(),
                    chain: "PROXY → JP".into(),
                    inbound: Inbound::Mixed,
                    up: 500,
                    down: 1500,
                }],
                total_up_delta: 600,
                total_down_delta: 1600,
                apps: vec![claude.clone()],
                upserts: vec![ConnectionUpsert {
                    id: "recent-conn".into(),
                    app: claude.key.clone(),
                    host: "api.anthropic.com".into(),
                    dest: "api.anthropic.com:443".into(),
                    network: "TCP".into(),
                    chain: "PROXY → JP".into(),
                    rule: "MATCH".into(),
                    inbound: Inbound::Mixed,
                    started_at: now - 30,
                    ended_at: None,
                    up: 500,
                    down: 1500,
                }],
                closes: vec![],
            })
            .unwrap();

        // First prune_if_due runs; immediate second call is throttled for 1 hour.
        let pruned = store.prune_if_due(now).unwrap().expect("should prune");
        assert_eq!(pruned.buckets_deleted, 1);
        assert_eq!(pruned.totals_deleted, 1);
        assert_eq!(pruned.connections_deleted, 1);
        assert!(store.prune_if_due(now + 60).unwrap().is_none());

        // Read-only reader sees surviving rows and never mutates.
        let reader = TrafficReader::open(&path).unwrap().expect("db exists");
        assert!(reader.has_any_data().unwrap());
        let rows = reader
            .summary(
                TimeRange::new(recent_min - 60, now + 60).unwrap(),
                GroupBy::App,
                &TrafficFilter::default(),
                None,
            )
            .unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].up, 500);
        assert_eq!(rows[0].down, 1500);
        assert_eq!(rows[0].connections, 1);

        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(format!("{}-wal", path.display()));
        let _ = fs::remove_file(format!("{}-shm", path.display()));
    }

    #[test]
    fn reader_returns_none_for_missing_db_without_creating_file() {
        let path = temp_db_path("missing");
        assert!(!path.exists());
        assert!(TrafficReader::open(&path).unwrap().is_none());
        assert!(!path.exists());
    }
}
