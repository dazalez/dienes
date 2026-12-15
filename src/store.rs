//! Persistence in an embedded SQLite file: the admin UI's time series, query log and connection
//! log, and the detector's verdicts. Writes are queued, never waited for, and applied in batches
//! by one thread; reads go through a second, read-only connection. Nothing here runs on the DNS
//! path.

use std::collections::HashSet;
use std::net::{Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, SyncSender};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant, SystemTime};

use anyhow::{Context, Result, anyhow, bail};
use rusqlite::backup::Progress;
use rusqlite::{Connection, MAIN_DB, OpenFlags, Row, params};
use tracing::{debug, warn};

use crate::admin::TempFile;
use crate::detector::Verdict;
use crate::metrics::{Counters, METRICS};
use crate::stats::{ConnectionRecord, QueryFilter, QueryPage, QueryRecord, SERIES, unix_millis};

/// Marks the file as a dienes database (SQLite `application_id`).
const APPLICATION_ID: i32 = 0x6469_656e;
const SCHEMA_VERSION: i32 = 1;
const QUEUE: usize = 1_024;
const PRUNE_EVERY: Duration = Duration::from_secs(3_600);
/// Distinct names (`path`, `decision`, …) read back as `&'static str`; more come only from a
/// tampered file and read as `unknown`.
const MAX_NAMES: usize = 256;
const AUTO_VACUUM_INCREMENTAL: i32 = 2;

const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS queries (
    id INTEGER PRIMARY KEY,
    at INTEGER NOT NULL,
    client TEXT NOT NULL,
    transport TEXT NOT NULL,
    name TEXT NOT NULL,
    qtype INTEGER NOT NULL,
    rcode INTEGER NOT NULL,
    path TEXT NOT NULL,
    decision TEXT NOT NULL,
    cause TEXT NOT NULL,
    configured INTEGER NOT NULL,
    ttl_cap INTEGER,
    upstream TEXT,
    upstream_us INTEGER,
    elapsed_us INTEGER NOT NULL,
    addresses TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS queries_at ON queries (at);
CREATE TABLE IF NOT EXISTS connections (
    id INTEGER PRIMARY KEY,
    started INTEGER NOT NULL,
    client TEXT NOT NULL,
    protocol TEXT NOT NULL,
    name TEXT,
    target TEXT,
    state TEXT NOT NULL,
    reason TEXT,
    duration_ms INTEGER,
    bytes_to_server INTEGER NOT NULL,
    bytes_to_client INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS connections_started ON connections (started);
CREATE TABLE IF NOT EXISTS series (
    step INTEGER NOT NULL,
    t INTEGER NOT NULL,
    counters TEXT NOT NULL,
    PRIMARY KEY (step, t)
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS verdicts (
    ip TEXT PRIMARY KEY,
    verdict TEXT NOT NULL,
    stored_at INTEGER NOT NULL,
    ttl_secs INTEGER NOT NULL
) WITHOUT ROWID;
";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredVerdict {
    pub ip: Ipv4Addr,
    pub verdict: Verdict,
    /// Unix time (ms).
    pub stored_at: u64,
    pub ttl: Duration,
}

enum Write {
    Queries(Vec<QueryRecord>),
    Connection(ConnectionRecord),
    /// Step of the series, start of the step and its sum so far.
    Points(Vec<(u64, u64, Counters)>),
    Verdict(StoredVerdict),
    Restore(PathBuf, mpsc::Sender<Result<()>>),
    Prune(mpsc::Sender<Result<()>>),
    #[cfg(test)]
    Flush(mpsc::Sender<()>),
}

pub struct Store {
    path: PathBuf,
    retention: Duration,
    writes: SyncSender<Write>,
    writer: Option<std::thread::JoinHandle<()>>,
    reader: Mutex<Connection>,
}

impl Drop for Store {
    /// Writes what is queued before returning, so the next configuration opens a database
    /// nobody else is writing to.
    fn drop(&mut self) {
        drop(std::mem::replace(&mut self.writes, mpsc::sync_channel(0).0));
        if let Some(writer) = self.writer.take() {
            let _ = writer.join();
        }
    }
}

impl Store {
    pub fn open(path: &Path, retention: Duration) -> Result<Arc<Self>> {
        remove_leftovers(path);
        let writer = open_writer(path)
            .with_context(|| format!("cannot open the database {}", path.display()))?;
        let reader = Connection::open_with_flags(
            path,
            OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )?;
        reader.busy_timeout(Duration::from_secs(5))?;
        let (writes, rx) = mpsc::sync_channel(QUEUE);
        let writer = std::thread::Builder::new()
            .name("dienes-store".into())
            .spawn(move || write_loop(writer, rx, retention))?;
        Ok(Arc::new(Self {
            path: path.to_owned(),
            retention,
            writes,
            writer: Some(writer),
            reader: Mutex::new(reader),
        }))
    }

    pub fn retention(&self) -> Duration {
        self.retention
    }

    /// Bytes on disk, write-ahead log included.
    pub fn size(&self) -> u64 {
        let len = |p: &Path| std::fs::metadata(p).map_or(0, |m| m.len());
        len(&self.path) + len(&sibling(&self.path, "-wal"))
    }

    fn queue(&self, write: Write) -> bool {
        self.writes.try_send(write).is_ok()
    }

    pub fn add_queries(&self, records: Vec<QueryRecord>) {
        if !self.queue(Write::Queries(records)) {
            METRICS.event_dropped();
        }
    }

    pub fn add_connection(&self, record: ConnectionRecord) {
        self.queue(Write::Connection(record));
    }

    pub fn save_points(&self, points: Vec<(u64, u64, Counters)>) {
        self.queue(Write::Points(points));
    }

    pub fn add_verdict(&self, verdict: StoredVerdict) {
        self.queue(Write::Verdict(verdict));
    }

    /// A new, unused path next to the database, for an upload or an export.
    pub fn temp_path(&self, purpose: &str) -> PathBuf {
        let mut bytes = [0u8; 8];
        getrandom::getrandom(&mut bytes).unwrap_or_default();
        let suffix: String = bytes.iter().map(|b| format!("{b:02x}")).collect();
        sibling(&self.path, &format!(".{purpose}-{suffix}"))
    }

    /// A consistent, compacted copy of the database.
    pub fn export(&self) -> Result<TempFile> {
        let file = TempFile::new(self.temp_path("export"));
        let target = file.path().to_str().context("non-UTF-8 database path")?;
        self.reader
            .lock()
            .unwrap()
            .execute("VACUUM INTO ?1", [target])?;
        Ok(file)
    }

    /// Replaces every row with those of the database at `path`, once it has been checked.
    pub fn import(&self, path: &Path) -> Result<()> {
        validate(path)?;
        self.wait_for(|reply| Write::Restore(path.to_owned(), reply))
    }

    /// Deletes what is past its retention now, without waiting for the hourly pass, and gives
    /// the space back to the file system.
    pub fn prune(&self) -> Result<()> {
        self.wait_for(Write::Prune)
    }

    fn wait_for(&self, write: impl FnOnce(mpsc::Sender<Result<()>>) -> Write) -> Result<()> {
        let (reply, done) = mpsc::channel();
        self.writes
            .send(write(reply))
            .map_err(|_| anyhow!("the database is closed"))?;
        done.recv().map_err(|_| anyhow!("the database is closed"))?
    }

    fn read<T>(&self, f: impl FnOnce(&Connection) -> rusqlite::Result<T>) -> Result<T> {
        Ok(f(&self.reader.lock().unwrap())?)
    }

    pub fn last_ids(&self) -> Result<(u64, u64)> {
        self.read(|c| {
            let max = |table| {
                c.query_row(
                    &format!("SELECT coalesce(max(id), 0) FROM {table}"),
                    [],
                    |r| r.get::<_, i64>(0),
                )
            };
            Ok((max("queries")? as u64, max("connections")? as u64))
        })
    }

    /// Every stored point, oldest first: step of the series, start of the step and its sum.
    pub fn points(&self) -> Result<Vec<(u64, u64, Counters)>> {
        self.read(|c| {
            let mut stmt = c.prepare("SELECT step, t, counters FROM series ORDER BY step, t")?;
            let rows = stmt.query_map([], |r| {
                Ok((
                    r.get::<_, i64>(0)? as u64,
                    r.get::<_, i64>(1)? as u64,
                    r.get::<_, String>(2)?,
                ))
            })?;
            Ok(rows
                .filter_map(|row| {
                    let (step, t, json) = row.ok()?;
                    Some((step, t, serde_json::from_str(&json).ok()?))
                })
                .collect())
        })
    }

    /// Queries logged since `from` (Unix time, ms), oldest first.
    pub fn queries_since(&self, from: u64) -> Result<Vec<QueryRecord>> {
        self.read(|c| {
            let mut stmt = c.prepare(&format!(
                "SELECT {QUERY_COLUMNS} FROM queries WHERE at >= ?1 ORDER BY id"
            ))?;
            let rows = stmt.query_map([from as i64], query_record)?;
            Ok(rows.filter_map(|r| r.ok().flatten()).collect())
        })
    }

    /// Newest first.
    pub fn queries(&self, filter: &QueryFilter) -> Result<QueryPage> {
        const WHERE: &str = "WHERE (?1 IS NULL OR instr(name, ?1) > 0 \
                                    OR substr(client, 1, length(?1)) = ?1)
                               AND (?2 IS NULL OR decision = ?2)
                               AND (?3 IS NULL OR path = ?3)
                               AND (?4 IS NULL OR qtype = ?4)";
        self.read(|c| {
            let filters = params![filter.search, filter.decision, filter.path, filter.qtype];
            let total: i64 = c.query_row(
                &format!("SELECT count(*) FROM queries {WHERE}"),
                filters,
                |r| r.get(0),
            )?;
            let mut stmt = c.prepare(&format!(
                "SELECT {QUERY_COLUMNS} FROM queries {WHERE} ORDER BY id DESC LIMIT ?5 OFFSET ?6"
            ))?;
            let rows = stmt.query_map(
                params![
                    filter.search,
                    filter.decision,
                    filter.path,
                    filter.qtype,
                    filter.limit as i64,
                    filter.offset as i64
                ],
                query_record,
            )?;
            Ok(QueryPage {
                total: total as usize,
                items: rows.filter_map(|r| r.ok().flatten()).collect(),
            })
        })
    }

    /// The `limit` newest connections, oldest first.
    pub fn recent_connections(&self, limit: usize) -> Result<Vec<ConnectionRecord>> {
        self.read(|c| {
            let mut stmt = c.prepare(
                "SELECT id, started, client, protocol, name, target, state, reason, duration_ms,
                        bytes_to_server, bytes_to_client
                 FROM connections ORDER BY id DESC LIMIT ?1",
            )?;
            let rows = stmt.query_map([limit as i64], |r| {
                Ok(Some(ConnectionRecord {
                    id: r.get::<_, i64>(0)? as u64,
                    started: r.get::<_, i64>(1)? as u64,
                    client: match r.get::<_, String>(2)?.parse() {
                        Ok(ip) => ip,
                        Err(_) => return Ok(None),
                    },
                    protocol: intern(&r.get::<_, String>(3)?),
                    name: r.get(4)?,
                    target: r
                        .get::<_, Option<String>>(5)?
                        .and_then(|t| t.parse::<SocketAddr>().ok()),
                    state: intern(&r.get::<_, String>(6)?),
                    reason: r.get::<_, Option<String>>(7)?.map(|s| intern(&s)),
                    duration_ms: r.get::<_, Option<i64>>(8)?.map(|d| d as u64),
                    bytes_to_server: r.get::<_, i64>(9)? as u64,
                    bytes_to_client: r.get::<_, i64>(10)? as u64,
                }))
            })?;
            let mut records: Vec<_> = rows.filter_map(|r| r.ok().flatten()).collect();
            records.reverse();
            Ok(records)
        })
    }

    /// Verdicts still valid.
    pub fn verdicts(&self) -> Result<Vec<StoredVerdict>> {
        let now = unix_millis(SystemTime::now()) as i64;
        self.read(|c| {
            let mut stmt = c.prepare(
                "SELECT ip, verdict, stored_at, ttl_secs FROM verdicts
                 WHERE stored_at + ttl_secs * 1000 > ?1",
            )?;
            let rows = stmt.query_map([now], |r| {
                let ip = r.get::<_, String>(0)?.parse().ok();
                let verdict = Verdict::parse(&r.get::<_, String>(1)?);
                Ok(ip.zip(verdict).map(|(ip, verdict)| StoredVerdict {
                    ip,
                    verdict,
                    stored_at: r.get::<_, i64>(2).unwrap_or_default() as u64,
                    ttl: Duration::from_secs(r.get::<_, i64>(3).unwrap_or_default() as u64),
                }))
            })?;
            Ok(rows.filter_map(|r| r.ok().flatten()).collect())
        })
    }

    /// Waits until every write queued so far is applied.
    #[cfg(test)]
    pub fn flush(&self) {
        let (tx, rx) = mpsc::channel();
        self.writes.send(Write::Flush(tx)).unwrap();
        rx.recv().unwrap();
    }
}

const QUERY_COLUMNS: &str = "id, at, client, transport, name, qtype, rcode, path, decision, cause, \
                             configured, ttl_cap, upstream, upstream_us, elapsed_us, addresses";

/// `None` for rows that do not parse, which only a tampered file holds.
fn query_record(r: &Row) -> rusqlite::Result<Option<QueryRecord>> {
    let Ok(client) = r.get::<_, String>(2)?.parse() else {
        return Ok(None);
    };
    let addresses: String = r.get(15)?;
    Ok(Some(QueryRecord {
        id: r.get::<_, i64>(0)? as u64,
        at: r.get::<_, i64>(1)? as u64,
        client,
        transport: intern(&r.get::<_, String>(3)?),
        name: r.get::<_, String>(4)?.into_boxed_str(),
        qtype: r.get(5)?,
        rcode: r.get(6)?,
        path: intern(&r.get::<_, String>(7)?),
        decision: intern(&r.get::<_, String>(8)?),
        cause: intern(&r.get::<_, String>(9)?),
        configured: r.get(10)?,
        ttl_cap: r.get(11)?,
        upstream: r.get::<_, Option<String>>(12)?.map(Arc::from),
        upstream_us: r.get::<_, Option<i64>>(13)?.map(|u| u as u64),
        elapsed_us: r.get::<_, i64>(14)? as u64,
        addresses: addresses
            .split(',')
            .filter_map(|a| a.parse().ok())
            .collect(),
    }))
}

fn intern(name: &str) -> &'static str {
    static NAMES: Mutex<Option<HashSet<&'static str>>> = Mutex::new(None);
    let mut names = NAMES.lock().unwrap();
    let names = names.get_or_insert_with(HashSet::new);
    if let Some(known) = names.get(name) {
        return known;
    }
    if names.len() >= MAX_NAMES {
        return "unknown";
    }
    let leaked: &'static str = Box::leak(name.into());
    names.insert(leaked);
    leaked
}

fn sibling(path: &Path, suffix: &str) -> PathBuf {
    let mut name = path.as_os_str().to_owned();
    name.push(suffix);
    PathBuf::from(name)
}

/// Uploads and exports interrupted by a crash.
fn remove_leftovers(path: &Path) {
    let (Some(dir), Some(name)) = (path.parent(), path.file_name()) else {
        return;
    };
    let dir = if dir.as_os_str().is_empty() {
        Path::new(".")
    } else {
        dir
    };
    let prefixes = ["import", "export"].map(|p| format!("{}.{p}-", name.to_string_lossy()));
    for entry in std::fs::read_dir(dir).into_iter().flatten().flatten() {
        let file = entry.file_name();
        if prefixes
            .iter()
            .any(|p| file.to_string_lossy().starts_with(p))
        {
            let _ = std::fs::remove_file(entry.path());
        }
    }
}

fn open_writer(path: &Path) -> Result<Connection> {
    let conn = Connection::open(path)?;
    conn.busy_timeout(Duration::from_secs(5))?;
    keep_temporary_files_beside(&conn, path)?;
    prepare(&conn)?;
    Ok(conn)
}

/// SQLite spills `VACUUM` and large sorts to temporary files in a system directory, which a
/// container with a read-only root lacks (`SQLITE_IOERR_GETTEMPPATH`); the database's own
/// directory is writable. The setting is process-wide and not thread-safe: only the first open,
/// before any other connection exists, makes it.
fn keep_temporary_files_beside(conn: &Connection, path: &Path) -> Result<()> {
    static SET: Mutex<bool> = Mutex::new(false);
    let mut set = SET.lock().unwrap_or_else(PoisonError::into_inner);
    if !*set {
        let dir = match path.parent() {
            Some(dir) if !dir.as_os_str().is_empty() => dir,
            _ => Path::new("."),
        };
        conn.pragma_update(None, "temp_store_directory", dir.to_string_lossy())?;
        *set = true;
    }
    Ok(())
}

/// Sets the pragmas and brings the schema up to date.
fn prepare(conn: &Connection) -> Result<()> {
    // Takes effect only before the first table is created; older files are converted below.
    conn.pragma_update(None, "auto_vacuum", "INCREMENTAL")?;
    conn.pragma_update(None, "journal_mode", "WAL")?;
    // Durable at every checkpoint; a crash loses at most the last batches.
    conn.pragma_update(None, "synchronous", "NORMAL")?;
    let (id, version) = header(conn)?;
    let empty: i64 = conn.query_row("SELECT count(*) FROM sqlite_master", [], |r| r.get(0))?;
    if empty > 0 && id != APPLICATION_ID {
        bail!("not a dienes database");
    }
    if version > SCHEMA_VERSION {
        bail!("written by a newer dienes (schema version {version})");
    }
    conn.execute_batch(SCHEMA)?;
    conn.pragma_update(None, "application_id", APPLICATION_ID)?;
    conn.pragma_update(None, "user_version", SCHEMA_VERSION)?;
    let auto_vacuum: i32 = conn.pragma_query_value(None, "auto_vacuum", |r| r.get(0))?;
    if auto_vacuum != AUTO_VACUUM_INCREMENTAL {
        debug!("rebuilding the database so that it can shrink");
        conn.execute_batch("VACUUM")?;
    }
    Ok(())
}

fn header(conn: &Connection) -> Result<(i32, i32)> {
    let id = conn.query_row("PRAGMA application_id", [], |r| r.get(0))?;
    let version = conn.query_row("PRAGMA user_version", [], |r| r.get(0))?;
    Ok((id, version))
}

/// Accepts only an intact dienes database that this version can read.
fn validate(path: &Path) -> Result<()> {
    let conn = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_ONLY)
        .context("not a SQLite database")?;
    let (id, version) = header(&conn).context("not a SQLite database")?;
    if id != APPLICATION_ID {
        bail!("not a dienes backup");
    }
    if !(1..=SCHEMA_VERSION).contains(&version) {
        bail!("unsupported backup (schema version {version})");
    }
    let check: String = conn.query_row("PRAGMA quick_check", [], |r| r.get(0))?;
    if check != "ok" {
        bail!("the backup is damaged: {check}");
    }
    Ok(())
}

fn write_loop(mut conn: Connection, rx: Receiver<Write>, retention: Duration) {
    let mut pruned: Option<Instant> = None;
    loop {
        if pruned.is_none_or(|p| p.elapsed() >= PRUNE_EVERY) {
            if let Err(e) = prune(&conn, retention) {
                warn!(error = %e, "cannot prune the database");
            }
            pruned = Some(Instant::now());
        }
        let first = match rx.recv_timeout(PRUNE_EVERY) {
            Ok(write) => write,
            Err(RecvTimeoutError::Timeout) => continue,
            Err(RecvTimeoutError::Disconnected) => return,
        };
        let mut batch = vec![first];
        batch.extend(rx.try_iter().take(QUEUE));
        let mut pending = Vec::new();
        for write in batch {
            match write {
                Write::Restore(path, reply) => {
                    if let Err(e) = apply(&mut conn, pending.drain(..)) {
                        warn!(error = %e, "cannot write to the database");
                    }
                    let _ = reply.send(restore(&mut conn, &path));
                }
                Write::Prune(reply) => {
                    if let Err(e) = apply(&mut conn, pending.drain(..)) {
                        warn!(error = %e, "cannot write to the database");
                    }
                    let _ = reply.send(prune(&conn, retention));
                    pruned = Some(Instant::now());
                }
                #[cfg(test)]
                Write::Flush(reply) => {
                    let _ = apply(&mut conn, pending.drain(..));
                    let _ = reply.send(());
                }
                write => pending.push(write),
            }
        }
        if let Err(e) = apply(&mut conn, pending.into_iter()) {
            warn!(error = %e, "cannot write to the database");
        }
    }
}

fn apply(conn: &mut Connection, writes: impl Iterator<Item = Write>) -> Result<()> {
    let tx = conn.transaction()?;
    for write in writes {
        match write {
            Write::Queries(records) => {
                let mut stmt = tx.prepare_cached(&format!(
                    "INSERT OR REPLACE INTO queries ({QUERY_COLUMNS})
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16)"
                ))?;
                for r in records {
                    let addresses: Vec<String> =
                        r.addresses.iter().map(|a| a.to_string()).collect();
                    stmt.execute(params![
                        r.id as i64,
                        r.at as i64,
                        r.client.to_string(),
                        r.transport,
                        &*r.name,
                        r.qtype,
                        r.rcode,
                        r.path,
                        r.decision,
                        r.cause,
                        r.configured,
                        r.ttl_cap,
                        r.upstream.as_deref(),
                        r.upstream_us.map(|u| u as i64),
                        r.elapsed_us as i64,
                        addresses.join(","),
                    ])?;
                }
            }
            Write::Connection(r) => {
                tx.prepare_cached(
                    "INSERT OR REPLACE INTO connections
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
                )?
                .execute(params![
                    r.id as i64,
                    r.started as i64,
                    r.client.to_string(),
                    r.protocol,
                    r.name,
                    r.target.map(|t| t.to_string()),
                    r.state,
                    r.reason,
                    r.duration_ms.map(|d| d as i64),
                    r.bytes_to_server as i64,
                    r.bytes_to_client as i64,
                ])?;
            }
            Write::Points(points) => {
                let mut stmt =
                    tx.prepare_cached("INSERT OR REPLACE INTO series VALUES (?1, ?2, ?3)")?;
                for (step, t, counters) in points {
                    stmt.execute(params![
                        step as i64,
                        t as i64,
                        serde_json::to_string(&counters)?
                    ])?;
                }
            }
            Write::Verdict(v) => {
                tx.prepare_cached("INSERT OR REPLACE INTO verdicts VALUES (?1, ?2, ?3, ?4)")?
                    .execute(params![
                        v.ip.to_string(),
                        v.verdict.name(),
                        v.stored_at as i64,
                        v.ttl.as_secs() as i64,
                    ])?;
            }
            Write::Restore(..) | Write::Prune(_) => unreachable!("applied on its own"),
            #[cfg(test)]
            Write::Flush(_) => unreachable!("applied on its own"),
        }
    }
    tx.commit()?;
    Ok(())
}

fn restore(conn: &mut Connection, path: &Path) -> Result<()> {
    conn.restore(MAIN_DB, path, None::<fn(Progress)>)
        .context("cannot replace the database")?;
    // The copy brings the backup's own header and schema version.
    prepare(conn)?;
    debug!("database replaced by an import");
    Ok(())
}

fn prune(conn: &Connection, retention: Duration) -> Result<()> {
    let now = SystemTime::now();
    let now_ms = unix_millis(now) as i64;
    let horizon = now_ms - retention.as_millis() as i64;
    conn.execute("DELETE FROM queries WHERE at < ?1", [horizon])?;
    conn.execute("DELETE FROM connections WHERE started < ?1", [horizon])?;
    conn.execute(
        "DELETE FROM verdicts WHERE stored_at + ttl_secs * 1000 <= ?1",
        [now_ms],
    )?;
    let now_secs = now_ms / 1000;
    for (step, capacity) in SERIES {
        let window = now_secs - (step * capacity as u64) as i64;
        conn.execute(
            "DELETE FROM series WHERE step = ?1 AND t < ?2",
            params![step as i64, window.max(horizon / 1000)],
        )?;
    }
    conn.execute(
        "DELETE FROM series WHERE step NOT IN (?1, ?2, ?3)",
        SERIES.map(|(step, _)| step as i64),
    )?;
    // Frees one page per step: it has to be stepped to the end.
    conn.prepare("PRAGMA incremental_vacuum")?
        .query([])?
        .mapped(|_| Ok(()))
        .collect::<rusqlite::Result<()>>()?;
    // The freed pages leave the main file only once checkpointed; TRUNCATE also empties the log.
    conn.query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |_| Ok(()))?;
    Ok(())
}

#[cfg(test)]
pub(crate) mod testutil {
    use super::*;

    /// A database in a directory of its own, removed with it.
    pub struct TestDb {
        pub dir: PathBuf,
    }

    impl TestDb {
        pub fn new() -> Self {
            let mut bytes = [0u8; 8];
            getrandom::getrandom(&mut bytes).unwrap();
            let name: String = bytes.iter().map(|b| format!("{b:02x}")).collect();
            let dir = std::env::temp_dir().join(format!("dienes-test-{name}"));
            std::fs::create_dir_all(&dir).unwrap();
            Self { dir }
        }

        pub fn path(&self) -> PathBuf {
            self.dir.join("dienes.sqlite")
        }

        pub fn open(&self) -> Arc<Store> {
            Store::open(&self.path(), Duration::from_secs(15 * 86_400)).unwrap()
        }
    }

    impl Drop for TestDb {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.dir);
        }
    }
}

#[cfg(test)]
mod tests {
    use std::net::IpAddr;

    use super::testutil::TestDb;
    use super::*;

    fn record(id: u64, at: u64, name: &str, decision: &'static str) -> QueryRecord {
        QueryRecord {
            id,
            at,
            client: IpAddr::from([10, 0, 0, id as u8]),
            transport: "udp",
            name: name.into(),
            qtype: 1,
            rcode: 0,
            path: "resolved",
            decision,
            cause: "probed",
            configured: false,
            ttl_cap: Some(60),
            upstream: Some(Arc::from("a.example")),
            upstream_us: Some(1_500),
            elapsed_us: 2_000,
            addresses: vec![Ipv4Addr::new(192, 0, 2, 1), Ipv4Addr::new(192, 0, 2, 2)],
        }
    }

    fn connection(id: u64, started: u64) -> ConnectionRecord {
        ConnectionRecord {
            id,
            started,
            client: IpAddr::from([10, 0, 0, 1]),
            protocol: "tls",
            name: Some("a.example".into()),
            target: Some("192.0.2.1:443".parse().unwrap()),
            state: "closed",
            reason: None,
            duration_ms: Some(10),
            bytes_to_server: 1,
            bytes_to_client: 2,
        }
    }

    fn now_ms() -> u64 {
        unix_millis(SystemTime::now())
    }

    #[test]
    fn queries_round_trip_and_filter() {
        let db = TestDb::new();
        let store = db.open();
        let now = now_ms();
        store.add_queries(vec![
            record(1, now, "a.example", "untouched"),
            record(2, now, "b.example", "rerouted"),
            record(3, now, "c.example", "rerouted"),
        ]);
        store.flush();

        let all = store
            .queries(&QueryFilter {
                limit: 2,
                ..Default::default()
            })
            .unwrap();
        assert_eq!(all.total, 3);
        assert_eq!(all.items[0].name.as_ref(), "c.example", "newest first");
        assert_eq!(all.items.len(), 2);
        let r = &all.items[1];
        assert_eq!(
            (r.decision, r.cause, r.path, r.transport),
            ("rerouted", "probed", "resolved", "udp")
        );
        assert_eq!(
            r.addresses,
            [Ipv4Addr::new(192, 0, 2, 1), Ipv4Addr::new(192, 0, 2, 2)]
        );
        assert_eq!((r.ttl_cap, r.upstream_us), (Some(60), Some(1_500)));
        assert_eq!(r.upstream.as_deref(), Some("a.example"));

        let rerouted = store
            .queries(&QueryFilter {
                decision: Some("rerouted".into()),
                search: Some("b.ex".into()),
                limit: 10,
                ..Default::default()
            })
            .unwrap();
        assert_eq!(rerouted.total, 1);
        let by_client = store
            .queries(&QueryFilter {
                search: Some("10.0.0.3".into()),
                limit: 10,
                ..Default::default()
            })
            .unwrap();
        assert_eq!(by_client.items[0].name.as_ref(), "c.example");
        assert_eq!(store.last_ids().unwrap(), (3, 0));
        assert_eq!(store.queries_since(now).unwrap().len(), 3);
    }

    #[test]
    fn dropping_the_store_writes_what_is_queued() {
        let db = TestDb::new();
        let store = db.open();
        store.add_queries(vec![record(1, now_ms(), "queued.example", "kept")]);
        drop(store);
        let reopened = db.open();
        let names: Vec<_> = reopened
            .queries_since(0)
            .unwrap()
            .into_iter()
            .map(|r| r.name)
            .collect();
        assert_eq!(names, [Box::from("queued.example")]);
    }

    #[test]
    fn data_outlives_the_process_and_old_rows_are_pruned() {
        let db = TestDb::new();
        let now = now_ms();
        {
            let store = db.open();
            let old = now - 16 * 86_400_000;
            store.add_queries(vec![
                record(1, old, "old.example", "kept"),
                record(2, now, "new.example", "kept"),
            ]);
            store.add_connection(connection(1, old));
            store.add_connection(connection(2, now));
            let counters = Counters {
                forwarded: 3,
                ..Counters::default()
            };
            store.save_points(vec![
                (60, now / 1000 / 60 * 60, counters),
                (60, 0, counters),
            ]);
            store.add_verdict(StoredVerdict {
                ip: Ipv4Addr::new(192, 0, 2, 1),
                verdict: Verdict::Blocked,
                stored_at: now,
                ttl: Duration::from_secs(600),
            });
            store.add_verdict(StoredVerdict {
                ip: Ipv4Addr::new(192, 0, 2, 2),
                verdict: Verdict::Reachable,
                stored_at: now - 700_000,
                ttl: Duration::from_secs(600),
            });
            store.flush();
        }
        // The previous writer thread pruned nothing: its rows were written after it started.
        let store = db.open();
        store.flush();
        let names: Vec<_> = store
            .queries_since(0)
            .unwrap()
            .into_iter()
            .map(|r| r.name)
            .collect();
        assert_eq!(names, [Box::from("new.example")]);
        let connections = store.recent_connections(10).unwrap();
        assert_eq!(connections.len(), 1);
        assert_eq!(
            connections[0].target,
            Some("192.0.2.1:443".parse().unwrap())
        );
        let points = store.points().unwrap();
        assert_eq!(points.len(), 1);
        assert_eq!(points[0].2.forwarded, 3);
        let verdicts = store.verdicts().unwrap();
        assert_eq!(verdicts.len(), 1);
        assert_eq!(verdicts[0].verdict, Verdict::Blocked);
    }

    #[test]
    fn pruning_on_demand_shrinks_the_file() {
        let db = TestDb::new();
        let store = db.open();
        let old = now_ms() - 16 * 86_400_000;
        let name = "a-long-name-that-takes-some-room.example";
        store.add_queries(
            (1..=5_000)
                .map(|id| record(id, old, name, "kept"))
                .collect(),
        );
        store.add_queries(vec![record(5_001, now_ms(), "new.example", "kept")]);
        store.flush();
        let full = store.size();

        store.prune().unwrap();
        assert_eq!(store.queries_since(0).unwrap().len(), 1);
        let pruned = store.size();
        assert!(pruned < full / 4, "{full} bytes -> {pruned} bytes");
    }

    #[test]
    fn series_points_past_the_retention_are_pruned() {
        let db = TestDb::new();
        let store = db.open();
        let hour = |ms: u64| ms / 1000 / 3_600 * 3_600;
        let now = now_ms();
        let old = now - 16 * 86_400_000;
        store.save_points(vec![
            (3_600, hour(old), Counters::default()),
            (3_600, hour(now), Counters::default()),
        ]);
        store.flush();

        store.prune().unwrap();
        let times: Vec<_> = store.points().unwrap().iter().map(|p| p.1).collect();
        assert_eq!(times, [hour(now)]);
    }

    #[test]
    fn temporary_files_go_beside_a_database() {
        let db = TestDb::new();
        drop(db.open());
        let dir: String = Connection::open_in_memory()
            .unwrap()
            .pragma_query_value(None, "temp_store_directory", |r| r.get(0))
            .unwrap();
        assert!(!dir.is_empty());
    }

    #[test]
    fn files_that_cannot_shrink_are_converted_at_start() {
        let db = TestDb::new();
        drop(db.open());
        let auto_vacuum = || -> i32 {
            Connection::open(db.path())
                .unwrap()
                .pragma_query_value(None, "auto_vacuum", |r| r.get(0))
                .unwrap()
        };
        assert_eq!(auto_vacuum(), AUTO_VACUUM_INCREMENTAL);
        Connection::open(db.path())
            .unwrap()
            .execute_batch("PRAGMA auto_vacuum = NONE; VACUUM")
            .unwrap();
        assert_eq!(auto_vacuum(), 0);

        drop(db.open());
        assert_eq!(auto_vacuum(), AUTO_VACUUM_INCREMENTAL);
    }

    #[test]
    fn an_export_imports_back_and_replaces_everything() {
        let db = TestDb::new();
        let store = db.open();
        let now = now_ms();
        store.add_queries(vec![record(1, now, "kept.example", "kept")]);
        store.flush();
        let backup = store.export().unwrap();

        store.add_queries(vec![record(2, now, "later.example", "kept")]);
        store.flush();
        store.import(backup.path()).unwrap();
        let names: Vec<_> = store
            .queries_since(0)
            .unwrap()
            .into_iter()
            .map(|r| r.name)
            .collect();
        assert_eq!(names, [Box::from("kept.example")]);

        store.add_queries(vec![record(3, now, "after.example", "kept")]);
        store.flush();
        assert_eq!(store.last_ids().unwrap().0, 3, "still writable");
    }

    #[test]
    fn imports_reject_anything_but_a_dienes_database() {
        let db = TestDb::new();
        let store = db.open();
        let text = db.dir.join("notes.txt");
        std::fs::write(&text, "not a database").unwrap();
        assert!(store.import(&text).is_err());

        let other = db.dir.join("other.sqlite");
        Connection::open(&other)
            .unwrap()
            .execute_batch("CREATE TABLE t (x)")
            .unwrap();
        let err = store.import(&other).unwrap_err().to_string();
        assert!(err.contains("not a dienes backup"), "{err}");
        assert!(
            Store::open(&other, Duration::from_secs(15 * 86_400)).is_err(),
            "never opened as its own database"
        );
    }

    #[test]
    fn leftover_transfers_are_removed_at_start() {
        let db = TestDb::new();
        let store = db.open();
        let leftover = store.temp_path("import");
        std::fs::write(&leftover, "partial").unwrap();
        drop(store);
        let _store = db.open();
        assert!(!leftover.exists());
    }
}
