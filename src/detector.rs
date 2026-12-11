use std::net::Ipv4Addr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::Result;
use moka::Expiry;
use moka::sync::Cache;
use tokio::net::TcpStream;
use tokio::sync::Semaphore;
use tokio::task::{JoinHandle, JoinSet};
use tracing::debug;

use crate::config::RerouteConfig;
use crate::ranges::Ranges;
use crate::singleflight::SingleFlight;

/// Share of a verdict's lifetime after which a hit triggers a background re-probe.
const REPROBE_AFTER: f64 = 0.8;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    Reachable,
    Blocked,
}

#[derive(Debug, Clone, Copy)]
struct Decision {
    verdict: Verdict,
    stored_at: Instant,
    ttl: Duration,
}

struct DecisionExpiry;

impl Expiry<Ipv4Addr, Decision> for DecisionExpiry {
    fn expire_after_create(&self, _: &Ipv4Addr, d: &Decision, _: Instant) -> Option<Duration> {
        Some(d.ttl)
    }

    fn expire_after_update(
        &self,
        _: &Ipv4Addr,
        d: &Decision,
        _: Instant,
        _: Option<Duration>,
    ) -> Option<Duration> {
        Some(d.ttl)
    }
}

pub struct Detector {
    ranges: Ranges,
    decisions: Cache<Ipv4Addr, Decision>,
    probes: SingleFlight<Ipv4Addr, Verdict>,
    permits: Semaphore,
    port: u16,
    budget: Duration,
    timeout: Duration,
    reachable_ttl: Duration,
    blocked_ttl: Duration,
}

impl Detector {
    pub fn new(cfg: &RerouteConfig) -> Result<Self> {
        Ok(Self {
            ranges: Ranges::parse(&cfg.candidate_ranges)?,
            decisions: Cache::builder()
                .max_capacity(100_000)
                .expire_after(DecisionExpiry)
                .build(),
            probes: SingleFlight::default(),
            permits: Semaphore::new(cfg.max_concurrent_probes.max(1)),
            port: cfg.probe_port,
            budget: Duration::from_millis(cfg.probe_budget_ms),
            timeout: Duration::from_millis(cfg.probe_timeout_ms),
            reachable_ttl: Duration::from_secs(cfg.reachable_ttl_secs),
            blocked_ttl: Duration::from_secs(cfg.blocked_ttl_secs),
        })
    }

    pub fn is_candidate(&self, ip: Ipv4Addr) -> bool {
        self.ranges.contains(ip)
    }

    pub async fn check_all(self: &Arc<Self>, ips: &[Ipv4Addr]) -> Vec<(Ipv4Addr, Verdict)> {
        let cached: Option<Vec<_>> = ips.iter().map(|&ip| Some((ip, self.cached(ip)?))).collect();
        if let Some(verdicts) = cached {
            return verdicts;
        }
        let mut set = JoinSet::new();
        for &ip in ips {
            let this = Arc::clone(self);
            set.spawn(async move { (ip, this.check(ip).await) });
        }
        set.join_all().await
    }

    pub async fn check(self: &Arc<Self>, ip: Ipv4Addr) -> Verdict {
        if let Some(verdict) = self.cached(ip) {
            return verdict;
        }
        // The probe keeps running past the budget and stores the definitive verdict.
        match tokio::time::timeout(self.budget, self.spawn_probe(ip)).await {
            Ok(Ok(verdict)) => verdict,
            _ => Verdict::Blocked,
        }
    }

    fn cached(self: &Arc<Self>, ip: Ipv4Addr) -> Option<Verdict> {
        let decision = self.decisions.get(&ip)?;
        let aged =
            decision.stored_at.elapsed().as_secs_f64() > decision.ttl.as_secs_f64() * REPROBE_AFTER;
        if aged && !self.probes.is_running(&ip) {
            self.spawn_probe(ip);
        }
        Some(decision.verdict)
    }

    fn spawn_probe(self: &Arc<Self>, ip: Ipv4Addr) -> JoinHandle<Verdict> {
        let this = Arc::clone(self);
        tokio::spawn(async move { this.probes.run(ip, || this.probe_and_store(ip)).await })
    }

    async fn probe_and_store(&self, ip: Ipv4Addr) -> Verdict {
        let verdict = {
            let _permit = self.permits.acquire().await;
            let connect = TcpStream::connect((ip, self.port));
            match tokio::time::timeout(self.timeout, connect).await {
                Ok(Ok(_)) => Verdict::Reachable,
                _ => Verdict::Blocked,
            }
        };
        let ttl = match verdict {
            Verdict::Reachable => self.reachable_ttl,
            Verdict::Blocked => self.blocked_ttl,
        };
        self.decisions.insert(
            ip,
            Decision {
                verdict,
                stored_at: Instant::now(),
                ttl,
            },
        );
        debug!(%ip, ?verdict, "probe verdict");
        verdict
    }
}

#[cfg(test)]
pub(crate) mod testutil {
    use tokio::net::TcpListener;

    use super::*;

    /// Detector for 127.0.0.0/8 probing the port of a listener on 127.0.0.1: that address is
    /// reachable and every other loopback address refuses the connection (blocked).
    pub async fn loopback_detector() -> (Arc<Detector>, TcpListener) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let cfg = RerouteConfig {
            candidate_ranges: vec!["127.0.0.0/8".into()],
            probe_port: listener.local_addr().unwrap().port(),
            ..Default::default()
        };
        (Arc::new(Detector::new(&cfg).unwrap()), listener)
    }
}

#[cfg(test)]
mod tests {
    use super::testutil::loopback_detector;
    use super::*;

    const UP: Ipv4Addr = Ipv4Addr::new(127, 0, 0, 1);
    const DOWN: Ipv4Addr = Ipv4Addr::new(127, 0, 0, 2);

    #[tokio::test]
    async fn candidates_follow_ranges() {
        let (d, _l) = loopback_detector().await;
        assert!(d.is_candidate(UP));
        assert!(!d.is_candidate(Ipv4Addr::new(10, 0, 0, 1)));
    }

    #[tokio::test]
    async fn probes_and_caches_verdicts() {
        let (d, listener) = loopback_detector().await;
        assert_eq!(d.check(UP).await, Verdict::Reachable);
        assert_eq!(d.check(DOWN).await, Verdict::Blocked);
        drop(listener);
        assert_eq!(d.check(UP).await, Verdict::Reachable, "cached verdict");
    }

    #[tokio::test]
    async fn check_all_mixes_verdicts() {
        let (d, _l) = loopback_detector().await;
        let mut verdicts = d.check_all(&[UP, DOWN]).await;
        verdicts.sort_by_key(|(ip, _)| *ip);
        assert_eq!(
            verdicts,
            [(UP, Verdict::Reachable), (DOWN, Verdict::Blocked)]
        );
    }

    #[tokio::test]
    async fn budget_bounds_the_wait() {
        let cfg = RerouteConfig {
            candidate_ranges: vec!["192.0.2.0/24".into()],
            probe_budget_ms: 50,
            ..Default::default()
        };
        let d = Arc::new(Detector::new(&cfg).unwrap());
        let t = Instant::now();
        // TEST-NET-1 is never routed: the connection times out or fails, never succeeds.
        assert_eq!(d.check(Ipv4Addr::new(192, 0, 2, 1)).await, Verdict::Blocked);
        assert!(t.elapsed() < Duration::from_secs(1));
    }
}
