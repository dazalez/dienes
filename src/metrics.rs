//! Process-wide counters, exposed in the Prometheus text format. Plain atomics keep recording
//! cheap enough for the hot path.

use std::fmt::Write;
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU64, Ordering::Relaxed};
use std::time::Duration;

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

const PATHS: [(DnsPath, &str); 5] = [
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

/// Upper bounds (s) of the latency buckets: from a cache hit to a slow upstream.
const BUCKETS: [f64; 12] = [
    0.0001, 0.00025, 0.0005, 0.001, 0.0025, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 1.0,
];

struct Histogram {
    buckets: [AtomicU64; BUCKETS.len()],
    count: AtomicU64,
    sum_nanos: AtomicU64,
}

impl Histogram {
    const fn new() -> Self {
        Self {
            buckets: [const { AtomicU64::new(0) }; BUCKETS.len()],
            count: AtomicU64::new(0),
            sum_nanos: AtomicU64::new(0),
        }
    }

    fn observe(&self, elapsed: Duration) {
        let secs = elapsed.as_secs_f64();
        if let Some(i) = BUCKETS.iter().position(|&le| secs <= le) {
            self.buckets[i].fetch_add(1, Relaxed);
        }
        self.count.fetch_add(1, Relaxed);
        self.sum_nanos.fetch_add(
            u64::try_from(elapsed.as_nanos()).unwrap_or(u64::MAX),
            Relaxed,
        );
    }
}

pub struct Metrics {
    dns_queries: [[AtomicU64; PATHS.len()]; 2],
    dns_duration: [Histogram; PATHS.len()],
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

    pub fn dns_answered(&self, transport: Transport, path: DnsPath, elapsed: Duration) {
        self.dns_queries[transport as usize][path as usize].fetch_add(1, Relaxed);
        self.dns_duration[path as usize].observe(elapsed);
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

    pub fn forward_ended(&self, to_server: u64, to_client: u64) {
        self.forward_active.fetch_sub(1, Relaxed);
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
            let count = h.count.load(Relaxed);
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
            "Bytes carried by finished tunnels, by direction.",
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
        m.dns_answered(Transport::Udp, DnsPath::Cache, Duration::from_micros(50));
        m.dns_answered(Transport::Udp, DnsPath::Cache, Duration::from_millis(3));
        m.dns_answered(Transport::Tcp, DnsPath::Cache, Duration::from_secs(5));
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
    }

    #[test]
    fn every_sample_line_belongs_to_a_declared_metric() {
        let m = Metrics::new();
        m.forward_started(Protocol::Tls);
        m.forward_ended(10, 20);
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
