//! Process-wide counters, exposed in the Prometheus text format. Plain atomics keep recording
//! cheap enough for the hot path.

use std::fmt::Write;
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU64, Ordering::Relaxed};
use std::time::Duration;

use serde::{Deserialize, Serialize};

pub use crate::policy::Decision;
pub use crate::resolver::Transport;

pub static METRICS: Metrics = Metrics::new();

#[derive(Debug, Clone, Copy)]
pub enum DnsPath {
    /// Fresh cache hit.
    Cache,
    /// Answered after resolving (upstream or kept upstream answer).
    Resolved,
    /// Expired answer served because the upstream failed.
    Stale,
    /// SERVFAIL: nothing could be resolved.
    Failed,
    /// Answered without resolving: malformed queries, unsupported opcodes, the canary domain.
    Local,
}

pub const PATHS: [(DnsPath, &str); 5] = [
    (DnsPath::Cache, "cache"),
    (DnsPath::Resolved, "resolved"),
    (DnsPath::Stale, "stale"),
    (DnsPath::Failed, "failed"),
    (DnsPath::Local, "local"),
];

#[derive(Debug, Clone, Copy)]
pub enum Protocol {
    Tls,
    Http,
}

impl DnsPath {
    pub fn name(self) -> &'static str {
        PATHS[self as usize].1
    }
}

/// Upper bounds (s) of the latency buckets: from a cache hit to a slow upstream.
pub const BUCKETS: [f64; 12] = [
    0.0001, 0.00025, 0.0005, 0.001, 0.0025, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 1.0,
];

/// The count is the sum of the buckets, not a counter of its own: read separately, the two
/// would disagree while answers are being recorded.
struct Histogram {
    /// One per bound, then one for what is above the last.
    buckets: [AtomicU64; BUCKETS.len() + 1],
    sum_nanos: AtomicU64,
}

impl Histogram {
    const fn new() -> Self {
        Self {
            buckets: [const { AtomicU64::new(0) }; BUCKETS.len() + 1],
            sum_nanos: AtomicU64::new(0),
        }
    }

    fn observe(&self, elapsed: Duration) {
        let secs = elapsed.as_secs_f64();
        let i = BUCKETS
            .iter()
            .position(|&le| secs <= le)
            .unwrap_or(BUCKETS.len());
        self.buckets[i].fetch_add(1, Relaxed);
        self.sum_nanos.fetch_add(
            u64::try_from(elapsed.as_nanos()).unwrap_or(u64::MAX),
            Relaxed,
        );
    }
}

/// Every counter at one point in time; the admin UI builds its time series from the differences
/// between snapshots, so the hot path pays nothing for them.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Counters {
    pub queries: [u64; PATHS.len()],
    pub decisions: [u64; Decision::ALL.len()],
    /// Latency histogram over every path, not cumulative; the last bucket is +Inf.
    pub latency: [u64; BUCKETS.len() + 1],
    pub latency_sum_nanos: u64,
    pub upstream_failures: u64,
    pub probes: [u64; 3],
    pub forwarded: u64,
    pub forward_rejected: u64,
    pub bytes_to_server: u64,
    pub bytes_to_client: u64,
    pub events_dropped: u64,
}

impl Counters {
    /// Applies `f` to every pair of matching fields.
    fn zip_with(&self, other: &Self, f: impl Fn(u64, u64) -> u64) -> Self {
        let mut out = Self::default();
        let pairs = |out: &mut [u64], a: &[u64], b: &[u64]| {
            for ((o, x), y) in out.iter_mut().zip(a).zip(b) {
                *o = f(*x, *y);
            }
        };
        pairs(&mut out.queries, &self.queries, &other.queries);
        pairs(&mut out.decisions, &self.decisions, &other.decisions);
        pairs(&mut out.latency, &self.latency, &other.latency);
        pairs(&mut out.probes, &self.probes, &other.probes);
        out.latency_sum_nanos = f(self.latency_sum_nanos, other.latency_sum_nanos);
        out.upstream_failures = f(self.upstream_failures, other.upstream_failures);
        out.forwarded = f(self.forwarded, other.forwarded);
        out.forward_rejected = f(self.forward_rejected, other.forward_rejected);
        out.bytes_to_server = f(self.bytes_to_server, other.bytes_to_server);
        out.bytes_to_client = f(self.bytes_to_client, other.bytes_to_client);
        out.events_dropped = f(self.events_dropped, other.events_dropped);
        out
    }

    pub fn since(&self, earlier: &Self) -> Self {
        self.zip_with(earlier, u64::saturating_sub)
    }

    pub fn add(&mut self, other: &Self) {
        *self = self.zip_with(other, u64::saturating_add);
    }

    /// Latency (s) below which `quantile` of the answers fall, interpolated within its bucket.
    pub fn latency_quantile(&self, quantile: f64) -> Option<f64> {
        let total: u64 = self.latency.iter().sum();
        if total == 0 {
            return None;
        }
        let rank = quantile * total as f64;
        let mut seen = 0.0;
        for (i, &count) in self.latency.iter().enumerate() {
            let next = seen + count as f64;
            if count > 0 && next >= rank {
                let Some(&upper) = BUCKETS.get(i) else {
                    return BUCKETS.last().copied();
                };
                let lower = if i == 0 { 0.0 } else { BUCKETS[i - 1] };
                return Some(lower + (upper - lower) * (rank - seen) / count as f64);
            }
            seen = next;
        }
        BUCKETS.last().copied()
    }

    pub fn latency_mean(&self) -> Option<f64> {
        let total: u64 = self.latency.iter().sum();
        (total > 0).then(|| self.latency_sum_nanos as f64 / 1e9 / total as f64)
    }
}

pub struct Metrics {
    dns_queries: [[AtomicU64; PATHS.len()]; 2],
    dns_duration: [Histogram; PATHS.len()],
    dns_decisions: [AtomicU64; Decision::ALL.len()],
    events_dropped: AtomicU64,
    upstream_failures: AtomicU64,
    probes: [AtomicU64; 3],
    rerouted_answers: AtomicU64,
    substituted_answers: AtomicU64,
    filtered_answers: AtomicU64,
    forwarded: [AtomicU64; 2],
    forward_rejected: AtomicU64,
    forward_active: AtomicI64,
    forwarded_bytes: [AtomicU64; 2],
    proxy_healthy: AtomicBool,
    feed_status: AtomicU64,
    ready: AtomicBool,
}

impl Metrics {
    const fn new() -> Self {
        Self {
            dns_queries: [const { [const { AtomicU64::new(0) }; PATHS.len()] }; 2],
            dns_duration: [const { Histogram::new() }; PATHS.len()],
            dns_decisions: [const { AtomicU64::new(0) }; Decision::ALL.len()],
            events_dropped: AtomicU64::new(0),
            upstream_failures: AtomicU64::new(0),
            probes: [const { AtomicU64::new(0) }; 3],
            rerouted_answers: AtomicU64::new(0),
            substituted_answers: AtomicU64::new(0),
            filtered_answers: AtomicU64::new(0),
            forwarded: [const { AtomicU64::new(0) }; 2],
            forward_rejected: AtomicU64::new(0),
            forward_active: AtomicI64::new(0),
            forwarded_bytes: [const { AtomicU64::new(0) }; 2],
            proxy_healthy: AtomicBool::new(false),
            feed_status: AtomicU64::new(0),
            ready: AtomicBool::new(false),
        }
    }

    pub fn dns_answered(
        &self,
        transport: Transport,
        path: DnsPath,
        decision: Decision,
        elapsed: Duration,
    ) {
        self.dns_queries[transport as usize][path as usize].fetch_add(1, Relaxed);
        self.dns_decisions[decision as usize].fetch_add(1, Relaxed);
        self.dns_duration[path as usize].observe(elapsed);
    }

    pub fn event_dropped(&self) {
        self.events_dropped.fetch_add(1, Relaxed);
    }

    pub fn snapshot(&self) -> Counters {
        let mut c = Counters::default();
        for (i, count) in c.queries.iter_mut().enumerate() {
            *count = self.dns_queries.iter().map(|t| t[i].load(Relaxed)).sum();
        }
        for (count, atomic) in c.decisions.iter_mut().zip(&self.dns_decisions) {
            *count = atomic.load(Relaxed);
        }
        for h in &self.dns_duration {
            for (count, bucket) in c.latency.iter_mut().zip(&h.buckets) {
                *count += bucket.load(Relaxed);
            }
            c.latency_sum_nanos += h.sum_nanos.load(Relaxed);
        }
        c.upstream_failures = self.upstream_failures.load(Relaxed);
        for (count, atomic) in c.probes.iter_mut().zip(&self.probes) {
            *count = atomic.load(Relaxed);
        }
        c.forwarded = self.forwarded.iter().map(|a| a.load(Relaxed)).sum();
        c.forward_rejected = self.forward_rejected.load(Relaxed);
        c.bytes_to_server = self.forwarded_bytes[0].load(Relaxed);
        c.bytes_to_client = self.forwarded_bytes[1].load(Relaxed);
        c.events_dropped = self.events_dropped.load(Relaxed);
        c
    }

    pub fn proxy_healthy(&self) -> bool {
        self.proxy_healthy.load(Relaxed)
    }

    pub fn feed_status(&self) -> u64 {
        self.feed_status.load(Relaxed)
    }

    pub fn forwards_active(&self) -> i64 {
        self.forward_active.load(Relaxed)
    }

    pub fn upstream_failed(&self) {
        self.upstream_failures.fetch_add(1, Relaxed);
    }

    /// `verdict`: 0 reachable, 1 blocked, 2 down.
    pub fn probed(&self, verdict: usize) {
        self.probes[verdict].fetch_add(1, Relaxed);
    }

    pub fn answer_rerouted(&self) {
        self.rerouted_answers.fetch_add(1, Relaxed);
    }

    pub fn answer_substituted(&self) {
        self.substituted_answers.fetch_add(1, Relaxed);
    }

    pub fn answer_filtered(&self) {
        self.filtered_answers.fetch_add(1, Relaxed);
    }

    pub fn forward_started(&self, protocol: Protocol) {
        self.forwarded[protocol as usize].fetch_add(1, Relaxed);
        self.forward_active.fetch_add(1, Relaxed);
    }

    pub fn forward_ended(&self) {
        self.forward_active.fetch_sub(1, Relaxed);
    }

    pub fn forwarded_bytes(&self, to_server: u64, to_client: u64) {
        self.forwarded_bytes[0].fetch_add(to_server, Relaxed);
        self.forwarded_bytes[1].fetch_add(to_client, Relaxed);
    }

    pub fn forward_rejected(&self) {
        self.forward_rejected.fetch_add(1, Relaxed);
    }

    pub fn set_proxy_healthy(&self, healthy: bool) {
        self.proxy_healthy.store(healthy, Relaxed);
    }

    /// 0 unknown, 1 no active block, 2 block active.
    pub fn set_feed_status(&self, status: u64) {
        self.feed_status.store(status, Relaxed);
    }

    pub fn set_ready(&self) {
        self.ready.store(true, Relaxed);
    }

    pub fn is_ready(&self) -> bool {
        self.ready.load(Relaxed)
    }

    pub fn render(&self) -> String {
        let mut out = String::with_capacity(8 * 1024);
        let o = &mut out;

        header(
            o,
            "dienes_dns_queries_total",
            "counter",
            "DNS queries answered, by transport and path.",
        );
        for (t, transport) in ["udp", "tcp"].iter().enumerate() {
            for (path, name) in PATHS {
                let v = self.dns_queries[t][path as usize].load(Relaxed);
                let _ = writeln!(
                    o,
                    "dienes_dns_queries_total{{transport=\"{transport}\",path=\"{name}\"}} {v}"
                );
            }
        }

        header(
            o,
            "dienes_dns_duration_seconds",
            "histogram",
            "Time to answer a DNS query, by path.",
        );
        for (path, name) in PATHS {
            let h = &self.dns_duration[path as usize];
            let mut cumulative = 0;
            for (le, bucket) in BUCKETS.iter().zip(&h.buckets) {
                cumulative += bucket.load(Relaxed);
                let _ = writeln!(
                    o,
                    "dienes_dns_duration_seconds_bucket{{path=\"{name}\",le=\"{le}\"}} {cumulative}"
                );
            }
            let count = cumulative + h.buckets[BUCKETS.len()].load(Relaxed);
            let sum = h.sum_nanos.load(Relaxed) as f64 / 1e9;
            let _ = writeln!(
                o,
                "dienes_dns_duration_seconds_bucket{{path=\"{name}\",le=\"+Inf\"}} {count}"
            );
            let _ = writeln!(
                o,
                "dienes_dns_duration_seconds_sum{{path=\"{name}\"}} {sum}"
            );
            let _ = writeln!(
                o,
                "dienes_dns_duration_seconds_count{{path=\"{name}\"}} {count}"
            );
        }

        header(
            o,
            "dienes_dns_answers_total",
            "counter",
            "DNS answers, by what the rerouting policy did to them.",
        );
        for decision in Decision::ALL {
            let _ = writeln!(
                o,
                "dienes_dns_answers_total{{decision=\"{}\"}} {}",
                decision.name(),
                self.dns_decisions[decision as usize].load(Relaxed)
            );
        }

        simple(
            o,
            "dienes_upstream_failures_total",
            "counter",
            "Queries no upstream could answer.",
            self.upstream_failures.load(Relaxed),
        );

        header(
            o,
            "dienes_probes_total",
            "counter",
            "Finished probes, by verdict.",
        );
        for (i, verdict) in ["reachable", "blocked", "down"].iter().enumerate() {
            let _ = writeln!(
                o,
                "dienes_probes_total{{verdict=\"{verdict}\"}} {}",
                self.probes[i].load(Relaxed)
            );
        }

        simple(
            o,
            "dienes_rerouted_answers_total",
            "counter",
            "A answers rewritten to point at the forwarder.",
            self.rerouted_answers.load(Relaxed),
        );
        simple(
            o,
            "dienes_substituted_answers_total",
            "counter",
            "A answers whose blocked addresses were replaced by their range's substitute.",
            self.substituted_answers.load(Relaxed),
        );
        simple(
            o,
            "dienes_filtered_answers_total",
            "counter",
            "A answers with blocked addresses removed.",
            self.filtered_answers.load(Relaxed),
        );

        header(
            o,
            "dienes_forwarded_connections_total",
            "counter",
            "Connections tunnelled through the proxy, by protocol.",
        );
        for (i, protocol) in ["tls", "http"].iter().enumerate() {
            let _ = writeln!(
                o,
                "dienes_forwarded_connections_total{{protocol=\"{protocol}\"}} {}",
                self.forwarded[i].load(Relaxed)
            );
        }
        simple(
            o,
            "dienes_forward_rejected_total",
            "counter",
            "Connections closed without a tunnel (unknown domain, bad handshake, proxy failure).",
            self.forward_rejected.load(Relaxed),
        );
        let active = self.forward_active.load(Relaxed);
        header(
            o,
            "dienes_forwarded_connections_active",
            "gauge",
            "Tunnels currently open.",
        );
        let _ = writeln!(o, "dienes_forwarded_connections_active {active}");

        header(
            o,
            "dienes_forwarded_bytes_total",
            "counter",
            "Bytes carried by tunnels, open or finished, by direction.",
        );
        for (i, direction) in ["to_server", "to_client"].iter().enumerate() {
            let _ = writeln!(
                o,
                "dienes_forwarded_bytes_total{{direction=\"{direction}\"}} {}",
                self.forwarded_bytes[i].load(Relaxed)
            );
        }

        simple(
            o,
            "dienes_proxy_healthy",
            "gauge",
            "1 while the proxy works; rerouting pauses otherwise.",
            u64::from(self.proxy_healthy.load(Relaxed)),
        );
        simple(
            o,
            "dienes_feed_status",
            "gauge",
            "IP block feeds: 0 unknown or unset, 1 no active block, 2 block active.",
            self.feed_status.load(Relaxed),
        );
        simple(
            o,
            "dienes_admin_events_dropped_total",
            "counter",
            "Query and connection events the admin UI lost because its queue was full.",
            self.events_dropped.load(Relaxed),
        );
        out
    }
}

fn header(out: &mut String, name: &str, kind: &str, help: &str) {
    let _ = writeln!(out, "# HELP {name} {help}\n# TYPE {name} {kind}");
}

fn simple(out: &mut String, name: &str, kind: &str, help: &str, value: u64) {
    header(out, name, kind, help);
    let _ = writeln!(out, "{name} {value}");
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn histogram_buckets_are_cumulative() {
        let m = Metrics::new();
        let d = Decision::Untouched;
        m.dns_answered(Transport::Udp, DnsPath::Cache, d, Duration::from_micros(50));
        m.dns_answered(Transport::Udp, DnsPath::Cache, d, Duration::from_millis(3));
        m.dns_answered(Transport::Tcp, DnsPath::Cache, d, Duration::from_secs(5));
        let text = m.render();
        assert!(text.contains("dienes_dns_queries_total{transport=\"udp\",path=\"cache\"} 2"));
        assert!(text.contains("dienes_dns_queries_total{transport=\"tcp\",path=\"cache\"} 1"));
        assert!(
            text.contains("dienes_dns_duration_seconds_bucket{path=\"cache\",le=\"0.0001\"} 1")
        );
        assert!(text.contains("dienes_dns_duration_seconds_bucket{path=\"cache\",le=\"0.005\"} 2"));
        assert!(text.contains("dienes_dns_duration_seconds_bucket{path=\"cache\",le=\"1\"} 2"));
        assert!(text.contains("dienes_dns_duration_seconds_bucket{path=\"cache\",le=\"+Inf\"} 3"));
        assert!(text.contains("dienes_dns_duration_seconds_count{path=\"cache\"} 3"));
        assert!(text.contains("dienes_dns_answers_total{decision=\"untouched\"} 3"));
    }

    #[test]
    fn snapshots_sum_transports_and_paths() {
        let m = Metrics::new();
        m.dns_answered(
            Transport::Udp,
            DnsPath::Cache,
            Decision::Rerouted,
            Duration::from_micros(50),
        );
        m.dns_answered(
            Transport::Tcp,
            DnsPath::Cache,
            Decision::Untouched,
            Duration::from_secs(5),
        );
        m.dns_answered(
            Transport::Udp,
            DnsPath::Resolved,
            Decision::Untouched,
            Duration::from_millis(3),
        );
        let c = m.snapshot();
        assert_eq!(c.queries[DnsPath::Cache as usize], 2);
        assert_eq!(c.queries[DnsPath::Resolved as usize], 1);
        assert_eq!(c.decisions[Decision::Rerouted as usize], 1);
        assert_eq!(c.decisions[Decision::Untouched as usize], 2);
        assert_eq!(c.latency[0], 1);
        assert_eq!(c.latency[BUCKETS.len()], 1, "over the last bound");
        assert_eq!(c.latency.iter().sum::<u64>(), 3);

        let later = Counters { forwarded: 5, ..c };
        let delta = later.since(&c);
        assert_eq!(delta.forwarded, 5);
        assert_eq!(delta.queries, [0; PATHS.len()]);
        let mut sum = c;
        sum.add(&delta);
        assert_eq!(sum, later);
    }

    #[test]
    fn quantiles_interpolate_within_buckets() {
        let mut c = Counters::default();
        assert_eq!(c.latency_quantile(0.95), None);
        c.latency[0] = 50; // <= 100 µs
        c.latency[3] = 50; // 0.5-1 ms
        c.latency_sum_nanos = 50 * 50_000 + 50 * 800_000;
        let p50 = c.latency_quantile(0.5).unwrap();
        assert!((p50 - 0.0001).abs() < 1e-9, "{p50}");
        let p95 = c.latency_quantile(0.95).unwrap();
        assert!(p95 > 0.0005 && p95 <= 0.001, "{p95}");
        assert!((c.latency_mean().unwrap() - 0.000425).abs() < 1e-9);
        c.latency[BUCKETS.len()] = 1000;
        assert_eq!(
            c.latency_quantile(0.99),
            Some(1.0),
            "capped at the last bound"
        );
    }

    #[test]
    fn every_sample_line_belongs_to_a_declared_metric() {
        let m = Metrics::new();
        m.forward_started(Protocol::Tls);
        m.forwarded_bytes(10, 20);
        m.forward_ended();
        let text = m.render();
        let declared: Vec<&str> = text
            .lines()
            .filter_map(|l| l.strip_prefix("# TYPE "))
            .filter_map(|l| l.split_whitespace().next())
            .collect();
        for line in text.lines().filter(|l| !l.starts_with('#')) {
            let name = line.split(['{', ' ']).next().unwrap();
            let base = name
                .trim_end_matches("_bucket")
                .trim_end_matches("_sum")
                .trim_end_matches("_count");
            assert!(
                declared.contains(&name) || declared.contains(&base),
                "{line}"
            );
        }
        assert!(text.contains("dienes_forwarded_bytes_total{direction=\"to_client\"} 20"));
        assert!(text.contains("dienes_forwarded_connections_active 0"));
    }
}
