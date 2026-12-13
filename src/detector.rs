use std::net::{Ipv4Addr, SocketAddr};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use anyhow::Result;
use moka::Expiry;
use moka::sync::Cache;
use tokio::net::TcpStream;
use tokio::sync::Semaphore;
use tokio::task::{JoinHandle, JoinSet};
use tracing::debug;

use crate::config::{CandidatesConfig, ProbeConfig};
use crate::feed::Feed;
use crate::metrics::METRICS;
use crate::proxy::Proxy;
use crate::ranges::{PrefixMap, Ranges};
use crate::singleflight::SingleFlight;
use crate::stats::unix_millis;
use crate::store::{Store, StoredVerdict};

/// Share of a verdict's lifetime after which a hit triggers a background re-probe.
const REPROBE_AFTER: f64 = 0.8;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    Reachable,
    Blocked,
    /// Unreachable both directly and through the proxy: rerouting would not help.
    Down,
}

/// How a verdict was reached, from the least to the most telling for the answer it decides.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Cause {
    #[default]
    None,
    /// Reused from the verdict cache.
    Cached,
    /// Probed while the query waited, within the budget.
    Probed,
    /// The probe outlasted the budget: blocked for this answer.
    OverBudget,
    /// Listed by an IP feed.
    IpFeed,
    /// The name is listed by a domain feed (decided by the policy, never by the detector).
    DomainFeed,
    /// The name is in `[reroute] domains` with `always` (decided by the policy).
    DomainConfig,
}

impl Cause {
    pub fn name(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Cached => "cached",
            Self::Probed => "probed",
            Self::OverBudget => "over_budget",
            Self::IpFeed => "ip_feed",
            Self::DomainFeed => "domain_feed",
            Self::DomainConfig => "domain_config",
        }
    }
}

impl Verdict {
    pub fn parse(name: &str) -> Option<Self> {
        match name {
            "reachable" => Some(Self::Reachable),
            "blocked" => Some(Self::Blocked),
            "down" => Some(Self::Down),
            _ => None,
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            Self::Reachable => "reachable",
            Self::Blocked => "blocked",
            Self::Down => "down",
        }
    }
}

#[derive(Debug, Clone, Copy)]
struct Decision {
    verdict: Verdict,
    stored_at: Instant,
    ttl: Duration,
}

struct DecisionExpiry;

impl Expiry<Ipv4Addr, Decision> for DecisionExpiry {
    // A verdict read back from the store was reached before it was inserted.
    fn expire_after_create(&self, _: &Ipv4Addr, d: &Decision, _: Instant) -> Option<Duration> {
        Some(d.ttl.saturating_sub(d.stored_at.elapsed()))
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
    substitutes: PrefixMap<Option<Ipv4Addr>>,
    feed: Option<Arc<Feed>>,
    proxy: Option<Arc<Proxy>>,
    decisions: Cache<Ipv4Addr, Decision>,
    probes: SingleFlight<Ipv4Addr, Verdict>,
    permits: Semaphore,
    ports: Vec<u16>,
    budget: Duration,
    timeout: Duration,
    reachable_ttl: Duration,
    blocked_ttl: Duration,
    store: OnceLock<Arc<Store>>,
}

impl Detector {
    pub fn new(
        candidates: &CandidatesConfig,
        probe: &ProbeConfig,
        feed: Option<Arc<Feed>>,
        proxy: Option<Arc<Proxy>>,
    ) -> Result<Self> {
        anyhow::ensure!(!probe.ports.is_empty(), "[probe] ports must name a port");
        let cidrs: Vec<&str> = candidates.ranges.iter().map(|r| r.range()).collect();
        let substitutes = candidates
            .ranges
            .iter()
            .map(|r| (r.range(), r.substitute()));
        Ok(Self {
            ranges: Ranges::parse(&cidrs)?,
            substitutes: PrefixMap::parse(substitutes)?,
            feed,
            proxy,
            decisions: Cache::builder()
                .max_capacity(100_000)
                .expire_after(DecisionExpiry)
                .build(),
            probes: SingleFlight::default(),
            permits: Semaphore::new(probe.max_concurrent.max(1)),
            ports: probe.ports.clone(),
            budget: probe.budget,
            timeout: probe.timeout,
            reachable_ttl: probe.reachable_lifetime,
            blocked_ttl: probe.blocked_lifetime,
            store: OnceLock::new(),
        })
    }

    /// Writes every verdict to `store` from now on, after reading back those still valid.
    pub fn persist_to(&self, store: Arc<Store>) -> anyhow::Result<()> {
        self.reload(&store)?;
        let _ = self.store.set(store);
        Ok(())
    }

    /// Replaces the cached verdicts with those in `store`.
    pub fn reload(&self, store: &Store) -> anyhow::Result<()> {
        let verdicts = store.verdicts()?;
        self.decisions.invalidate_all();
        let (now, now_instant) = (SystemTime::now(), Instant::now());
        for v in verdicts {
            let reached = UNIX_EPOCH + Duration::from_millis(v.stored_at);
            let age = now.duration_since(reached).unwrap_or_default();
            // Older than the system's uptime: too old to place on the monotonic clock.
            let Some(stored_at) = now_instant.checked_sub(age) else {
                continue;
            };
            if age < v.ttl {
                self.decisions.insert(
                    v.ip,
                    Decision {
                        verdict: v.verdict,
                        stored_at,
                        ttl: v.ttl,
                    },
                );
            }
        }
        Ok(())
    }

    pub fn is_candidate(&self, ip: Ipv4Addr) -> bool {
        self.ranges.contains(ip) || self.listed(ip)
    }

    /// The address configured to serve, in place of `ip`, the same sites as its range.
    pub fn substitute(&self, ip: Ipv4Addr) -> Option<Ipv4Addr> {
        self.substitutes.get(ip).copied().flatten()
    }

    fn listed(&self, ip: Ipv4Addr) -> bool {
        self.feed.as_ref().is_some_and(|f| f.lists(ip))
    }

    pub async fn check_all(self: &Arc<Self>, ips: &[Ipv4Addr]) -> Vec<(Ipv4Addr, Verdict, Cause)> {
        let known: Option<Vec<_>> = ips
            .iter()
            .map(|&ip| self.recall(ip).map(|(v, c)| (ip, v, c)))
            .collect();
        if let Some(verdicts) = known {
            return verdicts;
        }
        let mut set = JoinSet::new();
        for &ip in ips {
            let this = Arc::clone(self);
            set.spawn(async move {
                let (verdict, cause) = this.judge(ip).await;
                (ip, verdict, cause)
            });
        }
        set.join_all().await
    }

    #[cfg(test)]
    pub async fn check(self: &Arc<Self>, ip: Ipv4Addr) -> Verdict {
        self.judge(ip).await.0
    }

    async fn judge(self: &Arc<Self>, ip: Ipv4Addr) -> (Verdict, Cause) {
        if let Some(known) = self.recall(ip) {
            return known;
        }
        // The probe keeps running past the budget and stores the definitive verdict.
        match tokio::time::timeout(self.budget, self.spawn_probe(ip)).await {
            Ok(Ok(verdict)) => (verdict, Cause::Probed),
            _ => (Verdict::Blocked, Cause::OverBudget),
        }
    }

    #[cfg(test)]
    fn known(self: &Arc<Self>, ip: Ipv4Addr) -> Option<Verdict> {
        self.recall(ip).map(|(verdict, _)| verdict)
    }

    fn recall(self: &Arc<Self>, ip: Ipv4Addr) -> Option<(Verdict, Cause)> {
        if self.listed(ip) {
            return Some((Verdict::Blocked, Cause::IpFeed));
        }
        let decision = self.decisions.get(&ip)?;
        let aged =
            decision.stored_at.elapsed().as_secs_f64() > decision.ttl.as_secs_f64() * REPROBE_AFTER;
        if aged && !self.probes.is_running(&ip) {
            self.spawn_probe(ip);
        }
        Some((decision.verdict, Cause::Cached))
    }

    /// Cached verdicts: address, verdict, age and lifetime.
    pub fn verdicts(&self) -> Vec<(Ipv4Addr, Verdict, Duration, Duration)> {
        self.decisions
            .iter()
            .map(|(ip, d)| (*ip, d.verdict, d.stored_at.elapsed(), d.ttl))
            .collect()
    }

    fn spawn_probe(self: &Arc<Self>, ip: Ipv4Addr) -> JoinHandle<Verdict> {
        let this = Arc::clone(self);
        tokio::spawn(async move { this.probes.run(ip, || this.probe_and_store(ip)).await })
    }

    async fn probe_and_store(&self, ip: Ipv4Addr) -> Verdict {
        let verdict = {
            let _permit = self.permits.acquire().await;
            if self.connects_directly(ip).await {
                Verdict::Reachable
            } else {
                self.control(ip).await
            }
        };
        let ttl = match verdict {
            Verdict::Reachable => self.reachable_ttl,
            Verdict::Blocked | Verdict::Down => self.blocked_ttl,
        };
        self.decisions.insert(
            ip,
            Decision {
                verdict,
                stored_at: Instant::now(),
                ttl,
            },
        );
        if let Some(store) = self.store.get() {
            store.add_verdict(StoredVerdict {
                ip,
                verdict,
                stored_at: unix_millis(SystemTime::now()),
                ttl,
            });
        }
        METRICS.probed(verdict as usize);
        debug!(%ip, ?verdict, "probe verdict");
        verdict
    }

    /// Any port is enough: a server may well listen on only some of them, while an ISP block
    /// cuts every port of the address.
    async fn connects_directly(&self, ip: Ipv4Addr) -> bool {
        let attempts = self
            .ports
            .iter()
            .map(|&port| async move { TcpStream::connect((ip, port)).await.is_ok() });
        tokio::time::timeout(self.timeout, any_succeeds(attempts.collect()))
            .await
            .unwrap_or(false)
    }

    /// Retries an unreachable IP through the proxy to tell an ISP block from a dead server.
    /// Without a healthy proxy there is no way to tell, and it counts as blocked.
    async fn control(&self, ip: Ipv4Addr) -> Verdict {
        match &self.proxy {
            Some(proxy) if proxy.is_healthy() => {
                let attempts = self.ports.iter().map(|&port| {
                    let proxy = Arc::clone(proxy);
                    async move { proxy.connect(SocketAddr::from((ip, port))).await.is_ok() }
                });
                if any_succeeds(attempts.collect()).await {
                    Verdict::Blocked
                } else {
                    Verdict::Down
                }
            }
            _ => Verdict::Blocked,
        }
    }
}

/// Dropping the set on return aborts the attempts still running.
async fn any_succeeds(mut attempts: JoinSet<bool>) -> bool {
    while let Some(done) = attempts.join_next().await {
        if matches!(done, Ok(true)) {
            return true;
        }
    }
    false
}

#[cfg(test)]
pub(crate) mod testutil {
    use tokio::net::TcpListener;

    use super::*;

    /// Detector for 127.0.0.0/8 probing the port of a listener on 127.0.0.1: that address is
    /// reachable and every other loopback address refuses the connection (blocked).
    pub async fn loopback_detector() -> (Arc<Detector>, TcpListener) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let detector = detector_for("127.0.0.0/8", vec![listener.local_addr().unwrap().port()]);
        (Arc::new(detector), listener)
    }

    pub fn detector_for(range: &str, ports: Vec<u16>) -> Detector {
        let candidates = CandidatesConfig {
            ranges: vec![range.into()],
            ..Default::default()
        };
        let probe = ProbeConfig {
            ports,
            ..Default::default()
        };
        Detector::new(&candidates, &probe, None, None).unwrap()
    }
}

#[cfg(test)]
mod tests {
    use tokio::net::TcpListener;

    use super::testutil::{detector_for, loopback_detector};
    use super::*;
    use crate::config::{CandidateRange, SubstitutedRange};
    use crate::feed::testutil::FeedServer;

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
        verdicts.sort_by_key(|(ip, ..)| *ip);
        assert_eq!(
            verdicts,
            [
                (UP, Verdict::Reachable, Cause::Probed),
                (DOWN, Verdict::Blocked, Cause::Probed)
            ]
        );
        let again = d.check_all(&[UP]).await;
        assert_eq!(again, [(UP, Verdict::Reachable, Cause::Cached)]);
    }

    #[tokio::test]
    async fn any_open_port_makes_an_ip_reachable() {
        let (base, _l) = loopback_detector().await;
        let closed = TcpListener::bind("127.0.0.1:0")
            .await
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        let detector = |ports| Arc::new(detector_for("127.0.0.0/8", ports));
        let open = base.ports[0];
        assert_eq!(
            detector(vec![closed, open]).check(UP).await,
            Verdict::Reachable
        );
        assert_eq!(detector(vec![closed]).check(UP).await, Verdict::Blocked);
    }

    #[test]
    fn probe_ports_must_not_be_empty() {
        let probe = ProbeConfig {
            ports: Vec::new(),
            ..Default::default()
        };
        assert!(Detector::new(&CandidatesConfig::default(), &probe, None, None).is_err());
    }

    #[tokio::test]
    async fn budget_bounds_the_wait() {
        let candidates = CandidatesConfig {
            ranges: vec!["192.0.2.0/24".into()],
            ..Default::default()
        };
        let probe = ProbeConfig {
            budget: Duration::from_millis(50),
            ..Default::default()
        };
        let d = Arc::new(Detector::new(&candidates, &probe, None, None).unwrap());
        let t = Instant::now();
        // TEST-NET-1 is never routed: the connection times out or fails, never succeeds.
        assert_eq!(d.check(Ipv4Addr::new(192, 0, 2, 1)).await, Verdict::Blocked);
        assert!(t.elapsed() < Duration::from_secs(1));
    }

    async fn detector_with(
        feed: Option<Arc<Feed>>,
        proxy: Option<Arc<Proxy>>,
    ) -> (Arc<Detector>, tokio::net::TcpListener) {
        let (base, listener) = loopback_detector().await;
        let candidates = CandidatesConfig {
            ranges: vec!["127.0.0.0/8".into()],
            ..Default::default()
        };
        let probe = ProbeConfig {
            ports: base.ports.clone(),
            ..Default::default()
        };
        (
            Arc::new(Detector::new(&candidates, &probe, feed, proxy).unwrap()),
            listener,
        )
    }

    async fn healthy_proxy(exit: Option<SocketAddr>) -> Arc<Proxy> {
        let (addr, _) = crate::proxy::testutil::fake_proxy_with(None, exit).await;
        let proxy = Proxy::new(&addr.to_string(), None, Duration::from_secs(2), addr);
        proxy.set_healthy(true);
        Arc::new(proxy)
    }

    #[tokio::test]
    async fn feed_listed_ips_are_blocked_without_probing() {
        let server = FeedServer::start("10.9.9.9\n").await;
        let feed = Arc::new(server.feed(600));
        feed.refresh().await.unwrap();
        let (d, _l) = detector_with(Some(feed), None).await;
        let listed = Ipv4Addr::new(10, 9, 9, 9);
        assert!(
            d.is_candidate(listed),
            "listed IPs are candidates outside the ranges too"
        );
        assert_eq!(d.check(listed).await, Verdict::Blocked);
        assert!(!d.probes.is_running(&listed));
        assert!(d.decisions.get(&listed).is_none());
    }

    #[tokio::test]
    async fn unknown_ips_are_probed_while_no_block_is_active() {
        let server = FeedServer::start("").await;
        let feed = Arc::new(server.feed(600));
        feed.refresh().await.unwrap();
        let (d, _l) = detector_with(Some(feed), None).await;
        assert_eq!(
            d.check_all(&[DOWN]).await,
            [(DOWN, Verdict::Blocked, Cause::Probed)]
        );
    }

    #[tokio::test]
    async fn verdicts_of_unlisted_ips_outlive_a_block_starting() {
        let server = FeedServer::start("").await;
        let feed = Arc::new(server.feed(600));
        feed.refresh().await.unwrap();
        let (d, _l) = detector_with(Some(feed.clone()), None).await;
        d.check(UP).await;

        server.set("10.9.9.9\n");
        feed.refresh().await.unwrap();
        assert_eq!(d.known(UP), Some(Verdict::Reachable));
    }

    #[tokio::test]
    async fn control_probe_tells_blocked_from_down() {
        let exit = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let (d, _l) = detector_with(
            None,
            Some(healthy_proxy(Some(exit.local_addr().unwrap())).await),
        )
        .await;
        assert_eq!(
            d.check(DOWN).await,
            Verdict::Blocked,
            "reachable through the proxy"
        );

        let (d, _l) = detector_with(None, Some(healthy_proxy(None).await)).await;
        assert_eq!(
            d.check(DOWN).await,
            Verdict::Down,
            "unreachable through the proxy too"
        );
    }

    #[tokio::test]
    async fn verdicts_outlive_a_restart_with_their_remaining_lifetime() {
        let db = crate::store::testutil::TestDb::new();
        let store = db.open();
        let (d, _l) = loopback_detector().await;
        d.persist_to(store.clone()).unwrap();
        d.check(DOWN).await;
        store.flush();
        let now = unix_millis(SystemTime::now());
        store.add_verdict(StoredVerdict {
            ip: UP,
            verdict: Verdict::Reachable,
            stored_at: now - 100_000,
            ttl: Duration::from_secs(1_000),
        });
        store.flush();

        let (restarted, _l2) = loopback_detector().await;
        restarted.persist_to(store).unwrap();
        assert_eq!(restarted.known(DOWN), Some(Verdict::Blocked));
        let up = restarted
            .verdicts()
            .into_iter()
            .find(|(ip, ..)| *ip == UP)
            .unwrap();
        assert!(up.2 >= Duration::from_secs(100), "keeps its age");
    }

    #[tokio::test]
    async fn the_most_specific_range_gives_the_substitute() {
        let candidates = CandidatesConfig {
            ranges: vec![
                CandidateRange::Substituted(SubstitutedRange {
                    range: "10.0.0.0/8".into(),
                    substitute: Ipv4Addr::new(192, 0, 2, 80),
                }),
                "10.1.0.0/16".into(),
            ],
            ..Default::default()
        };
        let d = Detector::new(&candidates, &ProbeConfig::default(), None, None).unwrap();
        assert!(d.is_candidate(Ipv4Addr::new(10, 1, 0, 1)));
        assert_eq!(
            d.substitute(Ipv4Addr::new(10, 2, 0, 1)),
            Some(Ipv4Addr::new(192, 0, 2, 80))
        );
        assert_eq!(d.substitute(Ipv4Addr::new(10, 1, 0, 1)), None);
        assert_eq!(d.substitute(Ipv4Addr::new(192, 0, 2, 1)), None);
    }
}
