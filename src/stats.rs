//! What the admin UI shows, built in the background: time series from snapshots of the
//! process-wide counters, the query log and its top lists from query events, and the log of
//! forwarded connections. Nothing here runs on the DNS path. With a `Store`, everything is also
//! written to it and read back at start, and the query log is read from it.

use std::collections::{HashMap, VecDeque};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use anyhow::Result;
use serde::Serialize;
use tokio::sync::mpsc;

use crate::events::QueryEvent;
use crate::metrics::{Counters, DnsPath, METRICS, PATHS, Protocol, Transport};
use crate::policy::Decision;
use crate::store::Store;
use crate::wire;

/// Interval between two snapshots of the counters.
pub const SAMPLE_EVERY: Duration = Duration::from_secs(10);
/// Step (s) and length of the time series behind the 1 h, 24 h and 30 d ranges.
pub const SERIES: [(u64, usize); 3] = [(SAMPLE_EVERY.as_secs(), 360), (60, 1_440), (3_600, 720)];
/// Width of the buckets the top lists are counted in, and how many are kept (24 h).
const TALLY_SECS: u64 = 600;
const TALLIES: usize = 144;
/// Distinct names counted per bucket; the rest only add to `other`.
const TALLY_NAMES: usize = 2_000;
const TOP: usize = 10;
const EVENT_BATCH: usize = 256;

/// Counters at the last snapshot. Process-wide like `METRICS`, so that the sampler started by a
/// configuration reload goes on from there instead of counting everything since the process
/// started once more.
static SAMPLED: Mutex<Option<Counters>> = Mutex::new(None);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Range {
    Hour,
    Day,
    Week,
    Month,
}

impl Range {
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "1h" => Some(Self::Hour),
            "24h" => Some(Self::Day),
            "7d" => Some(Self::Week),
            "30d" => Some(Self::Month),
            _ => None,
        }
    }

    fn secs(self) -> u64 {
        match self {
            Self::Hour => 3_600,
            Self::Day => 86_400,
            Self::Week => 7 * 86_400,
            Self::Month => 30 * 86_400,
        }
    }

    fn series(self) -> usize {
        match self {
            Self::Hour => 0,
            Self::Day => 1,
            Self::Week | Self::Month => 2,
        }
    }

    /// Width (s) of the points sent for the range, a multiple of its series' step: about 50-60
    /// points, so that bars stay wide enough to see.
    fn point_secs(self) -> u64 {
        match self {
            Self::Hour => 60,
            Self::Day => 1_800,
            Self::Week => 3 * 3_600,
            Self::Month => 12 * 3_600,
        }
    }
}

/// Counter increments, summed per time step.
struct Series {
    step: u64,
    capacity: usize,
    points: VecDeque<(u64, Counters)>,
}

impl Series {
    fn new(step: u64, capacity: usize) -> Self {
        Self {
            step,
            capacity,
            points: VecDeque::with_capacity(capacity),
        }
    }

    fn record(&mut self, now: u64, delta: &Counters) {
        let start = now - now % self.step;
        match self.points.back_mut() {
            Some((t, sum)) if *t == start => sum.add(delta),
            _ => {
                if self.points.len() == self.capacity {
                    self.points.pop_front();
                }
                self.points.push_back((start, *delta));
            }
        }
    }

    fn last(&self) -> Option<(u64, u64, Counters)> {
        self.points.back().map(|(t, c)| (self.step, *t, *c))
    }

    fn since(&self, from: u64) -> impl Iterator<Item = &(u64, Counters)> {
        self.points
            .iter()
            .filter(move |(t, _)| *t + self.step > from)
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct QueryRecord {
    pub id: u64,
    /// Unix time (ms).
    pub at: u64,
    pub client: IpAddr,
    pub transport: &'static str,
    pub name: Box<str>,
    pub qtype: u16,
    pub rcode: u8,
    pub path: &'static str,
    pub decision: &'static str,
    pub cause: &'static str,
    pub configured: bool,
    pub ttl_cap: Option<u32>,
    /// Upstream that answered; `None` when the kept upstream answer was reused, or for answers
    /// that did not come from an upstream.
    pub upstream: Option<Arc<str>>,
    pub upstream_us: Option<u64>,
    pub elapsed_us: u64,
    pub addresses: Vec<Ipv4Addr>,
}

#[derive(Debug, Default, Clone)]
pub struct QueryFilter {
    /// Part of the name, or the client address.
    pub search: Option<String>,
    pub decision: Option<String>,
    pub path: Option<String>,
    pub qtype: Option<u16>,
    pub offset: usize,
    pub limit: usize,
}

impl QueryFilter {
    fn matches(&self, r: &QueryRecord) -> bool {
        let search = self
            .search
            .as_deref()
            .is_none_or(|s| r.name.contains(s) || r.client.to_string().starts_with(s));
        search
            && self.decision.as_deref().is_none_or(|d| r.decision == d)
            && self.path.as_deref().is_none_or(|p| r.path == p)
            && self.qtype.is_none_or(|t| r.qtype == t)
    }
}

#[derive(Debug, Serialize)]
pub struct QueryPage {
    pub total: usize,
    pub items: Vec<QueryRecord>,
}

#[derive(Default)]
struct Tally {
    start: u64,
    names: HashMap<Box<str>, u64>,
    /// Names whose answers the policy changed.
    affected: HashMap<Box<str>, u64>,
    clients: HashMap<IpAddr, u64>,
    qtypes: HashMap<u16, u64>,
    other: u64,
}

impl Tally {
    fn count(&mut self, r: &QueryRecord, affected: bool) {
        count_capped(&mut self.names, &r.name, &mut self.other);
        if affected {
            let mut ignored = 0;
            count_capped(&mut self.affected, &r.name, &mut ignored);
        }
        *self.clients.entry(r.client).or_default() += 1;
        *self.qtypes.entry(r.qtype).or_default() += 1;
    }
}

fn count_capped(map: &mut HashMap<Box<str>, u64>, name: &str, other: &mut u64) {
    if let Some(n) = map.get_mut(name) {
        *n += 1;
    } else if map.len() < TALLY_NAMES {
        map.insert(name.into(), 1);
    } else {
        *other += 1;
    }
}

struct QueryLog {
    next_id: u64,
    /// Queries kept in memory; 0 when they are read from the store.
    capacity: usize,
    recent: VecDeque<QueryRecord>,
    tallies: VecDeque<Tally>,
}

impl QueryLog {
    fn count(&mut self, record: &QueryRecord) {
        let bucket = record.at / 1000 / TALLY_SECS * TALLY_SECS;
        if self.tallies.back().is_none_or(|t| t.start != bucket) {
            if self.tallies.len() == TALLIES {
                self.tallies.pop_front();
            }
            self.tallies.push_back(Tally {
                start: bucket,
                ..Tally::default()
            });
        }
        let affected = matches!(record.decision, "filtered" | "substituted" | "rerouted");
        if let Some(tally) = self.tallies.back_mut() {
            tally.count(record, affected);
        }
    }

    fn remember(&mut self, record: QueryRecord) {
        if self.capacity == 0 {
            return;
        }
        if self.recent.len() == self.capacity {
            self.recent.pop_front();
        }
        self.recent.push_back(record);
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct Count<T> {
    pub key: T,
    pub count: u64,
}

#[derive(Debug, Serialize)]
pub struct Tops {
    /// Time actually covered, at most 24 h.
    pub window_secs: u64,
    pub domains: Vec<Count<Box<str>>>,
    pub affected: Vec<Count<Box<str>>>,
    pub clients: Vec<Count<IpAddr>>,
    pub qtypes: Vec<Count<u16>>,
    /// Queries for names beyond the distinct names counted.
    pub other: u64,
}

fn top<K: Clone + Ord>(map: HashMap<K, u64>, n: usize) -> Vec<Count<K>> {
    let mut all: Vec<Count<K>> = map
        .into_iter()
        .map(|(key, count)| Count { key, count })
        .collect();
    all.sort_unstable_by(|a, b| b.count.cmp(&a.count).then_with(|| a.key.cmp(&b.key)));
    all.truncate(n);
    all
}

#[derive(Debug, Clone, Serialize)]
pub struct ConnectionRecord {
    pub id: u64,
    /// Unix time (ms).
    pub started: u64,
    pub client: IpAddr,
    pub protocol: &'static str,
    pub name: Option<String>,
    pub target: Option<SocketAddr>,
    /// `open`, `closed` or `rejected`.
    pub state: &'static str,
    pub reason: Option<&'static str>,
    pub duration_ms: Option<u64>,
    pub bytes_to_server: u64,
    pub bytes_to_client: u64,
}

struct ConnectionLog {
    next_id: u64,
    capacity: usize,
    active: HashMap<u64, (ConnectionRecord, Instant)>,
    recent: VecDeque<ConnectionRecord>,
}

impl ConnectionLog {
    fn finish(&mut self, record: ConnectionRecord) {
        if self.recent.len() == self.capacity {
            self.recent.pop_front();
        }
        self.recent.push_back(record);
    }
}

#[derive(Debug, Serialize)]
pub struct Connections {
    pub active: Vec<ConnectionRecord>,
    pub recent: Vec<ConnectionRecord>,
}

#[derive(Debug, Serialize)]
pub struct Point {
    /// Unix time (s) of the start of the step.
    pub t: u64,
    pub paths: [u64; PATHS.len()],
    pub decisions: [u64; Decision::ALL.len()],
    pub mean_ms: Option<f64>,
    pub p95_ms: Option<f64>,
    pub forwarded: u64,
    pub rejected: u64,
    pub bytes: u64,
    pub probes: [u64; 3],
}

#[derive(Debug, Serialize)]
pub struct Totals {
    pub queries: u64,
    pub paths: [u64; PATHS.len()],
    pub decisions: [u64; Decision::ALL.len()],
    pub mean_ms: Option<f64>,
    pub p95_ms: Option<f64>,
    pub upstream_failures: u64,
    pub probes: [u64; 3],
    pub forwarded: u64,
    pub rejected: u64,
    pub bytes_to_server: u64,
    pub bytes_to_client: u64,
    pub events_dropped: u64,
}

#[derive(Debug, Serialize)]
pub struct Overview {
    /// Width of each point.
    pub step_secs: u64,
    /// Time the series holds samples for within the range, the running step counting only up to now.
    pub covered_secs: u64,
    pub paths: Vec<&'static str>,
    pub decisions: Vec<&'static str>,
    pub totals: Totals,
    pub points: Vec<Point>,
    /// Only with the query log enabled.
    pub tops: Option<Tops>,
}

/// When the first configuration started: a reload builds new `Stats` but the process goes on.
static STARTED: OnceLock<SystemTime> = OnceLock::new();

pub struct Stats {
    upstreams: Vec<Arc<str>>,
    query_log: Option<Mutex<QueryLog>>,
    series: Mutex<[Series; 3]>,
    connections: Mutex<ConnectionLog>,
    store: Option<Arc<Store>>,
}

impl Stats {
    /// `query_log_size`: queries kept for the query log; 0 disables it and the top lists.
    pub fn new(upstreams: Vec<String>, query_log_size: usize, connection_log_size: usize) -> Self {
        STARTED.get_or_init(SystemTime::now);
        Self {
            upstreams: upstreams.into_iter().map(Arc::from).collect(),
            query_log: (query_log_size > 0).then(|| {
                Mutex::new(QueryLog {
                    next_id: 1,
                    capacity: query_log_size,
                    recent: VecDeque::new(),
                    tallies: VecDeque::new(),
                })
            }),
            series: Mutex::new(SERIES.map(|(step, capacity)| Series::new(step, capacity))),
            connections: Mutex::new(ConnectionLog {
                next_id: 1,
                capacity: connection_log_size.max(1),
                active: HashMap::new(),
                recent: VecDeque::new(),
            }),
            store: None,
        }
    }

    /// Writes everything to `store` from now on, after reading back what it holds.
    pub fn with_store(mut self, store: Arc<Store>) -> Result<Self> {
        if let Some(log) = &self.query_log {
            log.lock().unwrap().capacity = 0;
        }
        self.store = Some(store);
        self.reload()?;
        Ok(self)
    }

    /// Replaces what is in memory with what the store holds.
    pub fn reload(&self) -> Result<()> {
        let Some(store) = &self.store else {
            return Ok(());
        };
        let (last_query, last_connection) = store.last_ids()?;
        let points = store.points()?;
        {
            let mut series = self.series.lock().unwrap();
            for s in series.iter_mut() {
                s.points.clear();
            }
            for (step, t, counters) in points {
                if let Some(s) = series.iter_mut().find(|s| s.step == step) {
                    if s.points.len() == s.capacity {
                        s.points.pop_front();
                    }
                    s.points.push_back((t, counters));
                }
            }
        }
        if let Some(log) = &self.query_log {
            let now = unix_secs(SystemTime::now());
            let from = now.saturating_sub(TALLY_SECS * TALLIES as u64) * 1000;
            let records = store.queries_since(from)?;
            let mut log = log.lock().unwrap();
            log.next_id = last_query + 1;
            log.tallies.clear();
            for record in &records {
                log.count(record);
            }
        }
        let mut connections = self.connections.lock().unwrap();
        let recent = store.recent_connections(connections.capacity)?;
        connections.next_id = connections.next_id.max(last_connection + 1);
        connections.recent = recent.into();
        Ok(())
    }

    pub fn store(&self) -> Option<&Arc<Store>> {
        self.store.as_ref()
    }

    pub fn uptime(&self) -> Duration {
        STARTED
            .get()
            .and_then(|t| t.elapsed().ok())
            .unwrap_or_default()
    }

    pub fn query_log_enabled(&self) -> bool {
        self.query_log.is_some()
    }

    pub fn upstreams(&self) -> &[Arc<str>] {
        &self.upstreams
    }

    /// Snapshots the process-wide counters forever.
    pub async fn sample(self: Arc<Self>) {
        let mut tick = tokio::time::interval(SAMPLE_EVERY);
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tick.tick().await;
            let delta = advance(&mut SAMPLED.lock().unwrap(), METRICS.snapshot());
            self.record_counters(unix_secs(SystemTime::now()), &delta);
        }
    }

    fn record_counters(&self, now: u64, delta: &Counters) {
        let mut series = self.series.lock().unwrap();
        for s in series.iter_mut() {
            s.record(now, delta);
        }
        if let Some(store) = &self.store {
            store.save_points(series.iter().filter_map(Series::last).collect());
        }
    }

    /// Stores query events until the channel closes, a batch per lock.
    pub async fn collect(self: Arc<Self>, mut rx: mpsc::Receiver<QueryEvent>) {
        let mut batch = Vec::with_capacity(EVENT_BATCH);
        while rx.recv_many(&mut batch, EVENT_BATCH).await > 0 {
            self.log_events(batch.drain(..));
        }
    }

    fn log_events(&self, events: impl Iterator<Item = QueryEvent>) {
        let Some(log) = &self.query_log else {
            return;
        };
        let mut records: Vec<_> = events.map(|ev| self.record_of(&ev)).collect();
        {
            let mut log = log.lock().unwrap();
            for record in &mut records {
                record.id = log.next_id;
                log.next_id += 1;
                log.count(record);
            }
            if self.store.is_none() {
                for record in records.drain(..) {
                    log.remember(record);
                }
            }
        }
        if let Some(store) = &self.store {
            store.add_queries(records);
        }
    }

    fn record_of(&self, ev: &QueryEvent) -> QueryRecord {
        let key = ev.key();
        let (name, qtype) = match key.len() {
            0 => (Box::from(""), 0),
            _ => (wire::key_name(key).into_boxed_str(), wire::key_qtype(key)),
        };
        let from_upstream = matches!(ev.path, DnsPath::Resolved);
        let upstream = ev
            .origin
            .upstream
            .filter(|_| from_upstream)
            .and_then(|i| self.upstreams.get(i as usize).cloned());
        QueryRecord {
            id: 0,
            at: unix_millis(ev.at),
            client: ev.client,
            transport: match ev.transport {
                Transport::Udp => "udp",
                Transport::Tcp => "tcp",
            },
            name,
            qtype,
            rcode: ev.rcode,
            path: ev.path.name(),
            decision: ev.applied.decision.name(),
            cause: ev.applied.cause.name(),
            configured: ev.applied.configured,
            ttl_cap: ev.applied.ttl_cap,
            upstream_us: upstream
                .as_ref()
                .map(|_| ev.origin.upstream_time.as_micros() as u64),
            upstream,
            elapsed_us: ev.elapsed.as_micros() as u64,
            addresses: ev.addresses().to_vec(),
        }
    }

    /// Newest first.
    pub async fn queries(&self, filter: QueryFilter) -> Result<QueryPage> {
        let Some(log) = &self.query_log else {
            return Ok(QueryPage {
                total: 0,
                items: Vec::new(),
            });
        };
        if let Some(store) = self.store.clone() {
            return tokio::task::spawn_blocking(move || store.queries(&filter)).await?;
        }
        let log = log.lock().unwrap();
        let mut total = 0;
        let mut items = Vec::with_capacity(filter.limit);
        for r in log.recent.iter().rev().filter(|r| filter.matches(r)) {
            if total >= filter.offset && items.len() < filter.limit {
                items.push(r.clone());
            }
            total += 1;
        }
        Ok(QueryPage { total, items })
    }

    pub fn overview(&self, range: Range) -> Overview {
        let now = unix_secs(SystemTime::now());
        let retention = self
            .store
            .as_ref()
            .map_or(u64::MAX, |s| s.retention().as_secs());
        let from = now.saturating_sub(range.secs().min(retention));
        let step_secs = range.point_secs();
        let (points, covered_secs, totals) = {
            let series = self.series.lock().unwrap();
            let series = &series[range.series()];
            let mut sum = Counters::default();
            let mut samples = 0;
            let mut last = 0;
            let mut buckets: Vec<(u64, Counters)> = Vec::new();
            for (t, c) in series.since(from) {
                sum.add(c);
                samples += 1;
                last = *t;
                let start = t - t % step_secs;
                match buckets.last_mut() {
                    Some((b, acc)) if *b == start => acc.add(c),
                    _ => buckets.push((start, *c)),
                }
            }
            let covered = match samples {
                0 => 0,
                n => (n - 1) * series.step + now.saturating_sub(last).min(series.step),
            };
            let points = buckets.iter().map(|(t, c)| point(*t, c)).collect();
            (points, covered, totals(&sum))
        };
        Overview {
            step_secs,
            covered_secs,
            paths: PATHS.iter().map(|(_, name)| *name).collect(),
            decisions: Decision::ALL.iter().map(|d| d.name()).collect(),
            totals,
            points,
            tops: self.tops(from.max(now.saturating_sub(TALLY_SECS * TALLIES as u64))),
        }
    }

    fn tops(&self, from: u64) -> Option<Tops> {
        let log = self.query_log.as_ref()?.lock().unwrap();
        let mut domains: HashMap<Box<str>, u64> = HashMap::new();
        let mut affected: HashMap<Box<str>, u64> = HashMap::new();
        let mut clients: HashMap<IpAddr, u64> = HashMap::new();
        let mut qtypes: HashMap<u16, u64> = HashMap::new();
        let mut other = 0;
        let mut oldest = None;
        for tally in log.tallies.iter().filter(|t| t.start + TALLY_SECS > from) {
            oldest.get_or_insert(tally.start);
            merge(&mut domains, &tally.names);
            merge(&mut affected, &tally.affected);
            merge(&mut clients, &tally.clients);
            merge(&mut qtypes, &tally.qtypes);
            other += tally.other;
        }
        let now = unix_secs(SystemTime::now());
        Some(Tops {
            window_secs: oldest.map_or(0, |t| now.saturating_sub(t.max(from))),
            domains: top(domains, TOP),
            affected: top(affected, TOP),
            clients: top(clients, TOP),
            qtypes: top(qtypes, TOP),
            other,
        })
    }

    pub fn connection_opened(
        &self,
        client: IpAddr,
        protocol: Protocol,
        name: &str,
        target: SocketAddr,
    ) -> u64 {
        let mut log = self.connections.lock().unwrap();
        let id = log.next_id;
        log.next_id += 1;
        let record = ConnectionRecord {
            id,
            started: unix_millis(SystemTime::now()),
            client,
            protocol: protocol_name(protocol),
            name: Some(name.to_owned()),
            target: Some(target),
            state: "open",
            reason: None,
            duration_ms: None,
            bytes_to_server: 0,
            bytes_to_client: 0,
        };
        log.active.insert(id, (record, Instant::now()));
        id
    }

    pub fn connection_closed(&self, id: u64, to_server: u64, to_client: u64) {
        let mut log = self.connections.lock().unwrap();
        if let Some((mut record, opened)) = log.active.remove(&id) {
            record.state = "closed";
            record.duration_ms = Some(opened.elapsed().as_millis() as u64);
            record.bytes_to_server = to_server;
            record.bytes_to_client = to_client;
            self.finish(&mut log, record);
        }
    }

    fn finish(&self, log: &mut ConnectionLog, record: ConnectionRecord) {
        if let Some(store) = &self.store {
            store.add_connection(record.clone());
        }
        log.finish(record);
    }

    pub fn connection_rejected(
        &self,
        client: IpAddr,
        protocol: Protocol,
        name: Option<String>,
        reason: &'static str,
    ) {
        let mut log = self.connections.lock().unwrap();
        let id = log.next_id;
        log.next_id += 1;
        let record = ConnectionRecord {
            id,
            started: unix_millis(SystemTime::now()),
            client,
            protocol: protocol_name(protocol),
            name,
            target: None,
            state: "rejected",
            reason: Some(reason),
            duration_ms: None,
            bytes_to_server: 0,
            bytes_to_client: 0,
        };
        self.finish(&mut log, record);
    }

    /// Newest first.
    pub fn connections(&self) -> Connections {
        let log = self.connections.lock().unwrap();
        let mut active: Vec<ConnectionRecord> = log
            .active
            .values()
            .map(|(record, opened)| ConnectionRecord {
                duration_ms: Some(opened.elapsed().as_millis() as u64),
                ..record.clone()
            })
            .collect();
        active.sort_unstable_by_key(|a| std::cmp::Reverse(a.id));
        Connections {
            active,
            recent: log.recent.iter().rev().cloned().collect(),
        }
    }
}

fn merge<K: Clone + Eq + std::hash::Hash>(into: &mut HashMap<K, u64>, from: &HashMap<K, u64>) {
    for (k, v) in from {
        *into.entry(k.clone()).or_default() += v;
    }
}

fn advance(last: &mut Option<Counters>, now: Counters) -> Counters {
    let delta = now.since(&last.unwrap_or_default());
    *last = Some(now);
    delta
}

fn point(t: u64, c: &Counters) -> Point {
    Point {
        t,
        paths: c.queries,
        decisions: c.decisions,
        mean_ms: c.latency_mean().map(|s| s * 1e3),
        p95_ms: c.latency_quantile(0.95).map(|s| s * 1e3),
        forwarded: c.forwarded,
        rejected: c.forward_rejected,
        bytes: c.bytes_to_server + c.bytes_to_client,
        probes: c.probes,
    }
}

fn totals(c: &Counters) -> Totals {
    Totals {
        queries: c.queries.iter().sum(),
        paths: c.queries,
        decisions: c.decisions,
        mean_ms: c.latency_mean().map(|s| s * 1e3),
        p95_ms: c.latency_quantile(0.95).map(|s| s * 1e3),
        upstream_failures: c.upstream_failures,
        probes: c.probes,
        forwarded: c.forwarded,
        rejected: c.forward_rejected,
        bytes_to_server: c.bytes_to_server,
        bytes_to_client: c.bytes_to_client,
        events_dropped: c.events_dropped,
    }
}

fn protocol_name(protocol: Protocol) -> &'static str {
    match protocol {
        Protocol::Tls => "tls",
        Protocol::Http => "http",
    }
}

fn unix_secs(t: SystemTime) -> u64 {
    t.duration_since(UNIX_EPOCH).unwrap_or_default().as_secs()
}

pub fn unix_millis(t: SystemTime) -> u64 {
    t.duration_since(UNIX_EPOCH).unwrap_or_default().as_millis() as u64
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cache::{Entry, Origin};
    use crate::config::CacheConfig;
    use crate::detector::Cause;
    use crate::events::Recorder;
    use crate::policy::Applied;
    use crate::wire::testutil::*;

    #[test]
    fn samples_after_a_reload_count_only_what_is_new() {
        let counters = |forwarded| Counters {
            forwarded,
            ..Counters::default()
        };
        let mut last = None;
        assert_eq!(advance(&mut last, counters(5)), counters(5));
        assert_eq!(advance(&mut last, counters(7)), counters(2));
        // A sampler started by a reload shares `last` with the previous one.
        assert_eq!(advance(&mut last, counters(7)), counters(0));
    }

    fn event(name: &str, client: [u8; 4], decision: Decision) -> QueryEvent {
        let key = [encode_name(name), vec![0, 1, 0, 1]].concat();
        let raw = a_response(name, &[[192, 0, 2, 1]], 300);
        let applied = Applied {
            decision,
            cause: Cause::IpFeed,
            ..Applied::default()
        };
        let entry = Entry::build(&key, &raw, &CacheConfig::default(), Instant::now(), applied)
            .unwrap()
            .with_origin(Origin {
                upstream: Some(1),
                upstream_time: Duration::from_millis(5),
            });
        QueryEvent::new(
            IpAddr::from(client),
            Transport::Udp,
            DnsPath::Resolved,
            &key,
            0,
            Some(&entry),
            Duration::from_millis(6),
        )
    }

    fn stats(log: usize) -> Stats {
        Stats::new(vec!["a.example".into(), "b.example".into()], log, 4)
    }

    #[tokio::test]
    async fn records_explain_the_answer() {
        let s = stats(10);
        s.log_events([event("www.example.com", [10, 0, 0, 1], Decision::Rerouted)].into_iter());
        let page = s
            .queries(QueryFilter {
                limit: 10,
                ..Default::default()
            })
            .await
            .unwrap();
        let r = &page.items[0];
        assert_eq!((r.id, &*r.name, r.qtype), (1, "www.example.com", 1));
        assert_eq!(
            (r.decision, r.cause, r.path),
            ("rerouted", "ip_feed", "resolved")
        );
        assert_eq!(r.upstream.as_deref(), Some("b.example"));
        assert_eq!((r.upstream_us, r.elapsed_us), (Some(5_000), 6_000));
        assert_eq!(r.addresses, [Ipv4Addr::new(192, 0, 2, 1)]);
    }

    #[tokio::test]
    async fn the_log_is_bounded_newest_first_and_filtered() {
        let s = stats(3);
        let events = (0..5).map(|i| {
            let decision = if i % 2 == 0 {
                Decision::Untouched
            } else {
                Decision::Rerouted
            };
            event(&format!("n{i}.example"), [10, 0, 0, i], decision)
        });
        s.log_events(events);
        let all = s
            .queries(QueryFilter {
                limit: 2,
                ..Default::default()
            })
            .await
            .unwrap();
        assert_eq!(all.total, 3);
        let names: Vec<_> = all.items.iter().map(|r| &*r.name).collect();
        assert_eq!(names, ["n4.example", "n3.example"]);

        let rerouted = s
            .queries(QueryFilter {
                decision: Some("rerouted".into()),
                limit: 10,
                ..Default::default()
            })
            .await
            .unwrap();
        assert_eq!(rerouted.total, 1);
        let by_client = s
            .queries(QueryFilter {
                search: Some("10.0.0.2".into()),
                limit: 10,
                ..Default::default()
            })
            .await
            .unwrap();
        assert_eq!(by_client.items[0].name.as_ref(), "n2.example");
    }

    #[test]
    fn tops_count_names_clients_and_affected_names() {
        let s = stats(100);
        s.log_events(
            [
                event("a.example", [10, 0, 0, 1], Decision::Untouched),
                event("a.example", [10, 0, 0, 1], Decision::Untouched),
                event("b.example", [10, 0, 0, 2], Decision::Rerouted),
                event("c.example", [10, 0, 0, 3], Decision::Kept),
                event("d.example", [10, 0, 0, 4], Decision::ProxyDown),
                event("e.example", [10, 0, 0, 5], Decision::Suppressed),
            ]
            .into_iter(),
        );
        let tops = s.overview(Range::Hour).tops.unwrap();
        assert_eq!(tops.domains[0].key.as_ref(), "a.example");
        assert_eq!(tops.domains[0].count, 2);
        assert_eq!(tops.affected.len(), 1);
        assert_eq!(tops.affected[0].key.as_ref(), "b.example");
        assert_eq!(tops.clients[0].key, IpAddr::from([10, 0, 0, 1]));
        assert_eq!(tops.qtypes[0].count, 6);
    }

    #[tokio::test]
    async fn without_the_query_log_nothing_is_kept() {
        let s = stats(0);
        s.log_events([event("a.example", [10, 0, 0, 1], Decision::Untouched)].into_iter());
        assert!(!s.query_log_enabled());
        assert_eq!(
            s.queries(QueryFilter {
                limit: 10,
                ..Default::default()
            })
            .await
            .unwrap()
            .total,
            0
        );
        assert!(s.overview(Range::Day).tops.is_none());
    }

    #[test]
    fn series_sum_counters_per_step() {
        let s = stats(0);
        let now = unix_secs(SystemTime::now());
        let delta = Counters {
            forwarded: 2,
            queries: [1, 0, 0, 0, 0],
            ..Counters::default()
        };
        s.record_counters(now - 20, &delta);
        s.record_counters(now - 10, &delta);
        s.record_counters(now, &delta);
        let hour = s.overview(Range::Hour);
        assert_eq!(hour.step_secs, 60);
        assert!(hour.points.len() <= 2, "10 s steps summed per minute");
        assert!(hour.points.iter().all(|p| p.t % 60 == 0));
        assert_eq!(hour.points.iter().map(|p| p.forwarded).sum::<u64>(), 6);
        assert_eq!(hour.covered_secs, 20 + now % 10);
        assert_eq!(hour.totals.forwarded, 6);
        assert_eq!(hour.totals.queries, 3);
        let month = s.overview(Range::Month);
        assert_eq!(month.totals.forwarded, 6);
        assert!(month.points.len() <= 2, "12 h points");

        let mut series = Series::new(10, 2);
        for t in [0, 10, 20] {
            series.record(t, &delta);
        }
        assert_eq!(series.points.len(), 2, "bounded");
        assert_eq!(series.points[0].0, 10);
    }

    #[test]
    fn points_are_whole_series_steps() {
        for range in [Range::Hour, Range::Day, Range::Week, Range::Month] {
            let step = SERIES[range.series()].0;
            assert_eq!(range.point_secs() % step, 0, "{range:?}");
            let points = range.secs() / range.point_secs();
            assert!((40..=80).contains(&points), "{range:?}: {points}");
        }
    }

    #[test]
    fn overview_without_samples_covers_nothing() {
        let overview = stats(0).overview(Range::Week);
        assert!(overview.points.is_empty());
        assert_eq!(overview.covered_secs, 0);
    }

    #[test]
    fn connections_move_from_active_to_recent() {
        let s = stats(0);
        let client = IpAddr::from([10, 0, 0, 1]);
        let id = s.connection_opened(
            client,
            Protocol::Tls,
            "a.example",
            "192.0.2.1:443".parse().unwrap(),
        );
        s.connection_rejected(client, Protocol::Http, None, "not_rerouted");
        let c = s.connections();
        assert_eq!(c.active.len(), 1);
        assert_eq!(c.recent[0].reason, Some("not_rerouted"));

        s.connection_closed(id, 10, 20);
        let c = s.connections();
        assert!(c.active.is_empty());
        assert_eq!(c.recent[0].state, "closed");
        assert_eq!(
            (c.recent[0].bytes_to_server, c.recent[0].bytes_to_client),
            (10, 20)
        );
        for _ in 0..10 {
            s.connection_rejected(client, Protocol::Http, None, "busy");
        }
        assert_eq!(s.connections().recent.len(), 4, "bounded");
    }

    #[tokio::test]
    async fn with_a_store_everything_is_read_back_after_a_restart() {
        let db = crate::store::testutil::TestDb::new();
        let store = db.open();
        let client = IpAddr::from([10, 0, 0, 1]);
        let delta = Counters {
            forwarded: 2,
            ..Counters::default()
        };
        {
            let s = stats(10).with_store(store.clone()).unwrap();
            s.log_events(
                [
                    event("a.example", [10, 0, 0, 1], Decision::Rerouted),
                    event("b.example", [10, 0, 0, 2], Decision::Untouched),
                ]
                .into_iter(),
            );
            s.record_counters(unix_secs(SystemTime::now()), &delta);
            s.connection_rejected(client, Protocol::Http, None, "busy");
            store.flush();
        }

        let s = stats(10).with_store(store.clone()).unwrap();
        let page = s
            .queries(QueryFilter {
                limit: 10,
                ..Default::default()
            })
            .await
            .unwrap();
        assert_eq!(page.total, 2);
        assert_eq!(page.items[0].name.as_ref(), "b.example");
        let overview = s.overview(Range::Hour);
        assert_eq!(overview.totals.forwarded, 2);
        let tops = overview.tops.unwrap();
        assert_eq!(tops.affected[0].key.as_ref(), "a.example");
        assert_eq!(s.connections().recent[0].reason, Some("busy"));

        s.log_events([event("c.example", [10, 0, 0, 3], Decision::Kept)].into_iter());
        store.flush();
        let page = s
            .queries(QueryFilter {
                limit: 1,
                ..Default::default()
            })
            .await
            .unwrap();
        assert_eq!(page.items[0].id, 3, "ids continue");
    }

    #[test]
    fn with_a_store_the_overview_stops_at_the_retention() {
        let db = crate::store::testutil::TestDb::new();
        let s = stats(0).with_store(db.open()).unwrap();
        let now = unix_secs(SystemTime::now());
        let delta = Counters {
            forwarded: 1,
            ..Counters::default()
        };
        s.record_counters(now - 20 * 86_400, &delta);
        s.record_counters(now, &delta);
        assert_eq!(s.overview(Range::Month).totals.forwarded, 1);
    }

    #[tokio::test]
    async fn events_flow_from_the_recorder_to_the_log() {
        let s = Arc::new(stats(10));
        let (recorder, rx) = Recorder::channel(16);
        tokio::spawn(s.clone().collect(rx));
        recorder.record(event("a.example", [10, 0, 0, 1], Decision::Kept));
        for _ in 0..100 {
            if s.queries(QueryFilter {
                limit: 1,
                ..Default::default()
            })
            .await
            .unwrap()
            .total
                == 1
            {
                return;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        panic!("the event never reached the log");
    }
}
