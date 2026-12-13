use std::future::Future;
use std::net::IpAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::time::{Duration, Instant};

use tracing::warn;

use crate::cache::{DnsCache, Entry, Key, Lookup, Origin};
use crate::config::CacheConfig;
use crate::events::{QueryEvent, Recorder};
use crate::metrics::{DnsPath, METRICS};
use crate::policy::{self, Applied, Decision, Policy};
use crate::singleflight::SingleFlight;
use crate::upstream::Upstream;
use crate::wire::{self, MAX_KEY_LEN, ParseError, Query};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Transport {
    Udp,
    Tcp,
}

/// Outcome of the fast path, which must never wait.
pub enum Fast {
    Done(Vec<u8>),
    Drop,
    Slow,
}

pub struct Resolver {
    cache: DnsCache,
    /// Upstream answers kept for their own TTL, so the policy can be applied again after the
    /// shorter served TTL expires without asking the upstream.
    upstream_answers: DnsCache,
    upstream: Upstream,
    flights: SingleFlight<Key, Option<Arc<Entry>>>,
    policy: Option<Policy>,
    stale_ttl: u32,
    stale_refresh_timeout: Duration,
    cache_cfg: CacheConfig,
    recorder: Option<Recorder>,
}

impl Resolver {
    pub fn new(upstream: Upstream, policy: Option<Policy>, cfg: &CacheConfig) -> Self {
        Self {
            cache: DnsCache::new(cfg),
            upstream_answers: DnsCache::new(cfg),
            upstream,
            flights: SingleFlight::default(),
            policy,
            stale_ttl: cfg.stale.ttl,
            stale_refresh_timeout: cfg.stale.refresh_timeout,
            cache_cfg: cfg.clone(),
            recorder: None,
        }
    }

    /// Sends an event for every answered query to `recorder`.
    pub fn with_recorder(self, recorder: Recorder) -> Self {
        Self {
            recorder: Some(recorder),
            ..self
        }
    }

    pub fn upstream(&self) -> &Upstream {
        &self.upstream
    }

    pub fn policy(&self) -> Option<&Policy> {
        self.policy.as_ref()
    }

    pub fn try_fast(self: &Arc<Self>, msg: &[u8], transport: Transport, client: IpAddr) -> Fast {
        let start = Instant::now();
        let asker = Asker {
            transport,
            client,
            start,
        };
        let q = match wire::parse_query(msg) {
            Ok(q) => q,
            Err(e) => {
                return error_for(msg, e).map_or(Fast::Drop, |resp| {
                    Fast::Done(self.answered(&asker, DnsPath::Local, resp, &[], None))
                });
            }
        };
        let mut buf = [0u8; MAX_KEY_LEN];
        let key = q.key(&mut buf);
        if wire::is_canary(key) {
            let resp = wire::error_response(msg, Some(q.question()), wire::RCODE_NXDOMAIN);
            return Fast::Done(self.answered(&asker, DnsPath::Local, resp, key, None));
        }
        match self.lookup(key, start) {
            Lookup::Fresh { entry, prefetch } => {
                if prefetch {
                    self.spawn_refresh(key);
                }
                let resp = finish(entry.render(&q, start, None), &q, transport);
                Fast::Done(self.answered(&asker, DnsPath::Cache, resp, key, Some(&entry)))
            }
            Lookup::Stale(_) | Lookup::Miss => Fast::Slow,
        }
    }

    fn answered(
        &self,
        asker: &Asker,
        path: DnsPath,
        resp: Vec<u8>,
        key: &[u8],
        entry: Option<&Entry>,
    ) -> Vec<u8> {
        let elapsed = asker.start.elapsed();
        let decision = entry.map_or(Decision::Untouched, |e| e.applied().decision);
        METRICS.dns_answered(asker.transport, path, decision, elapsed);
        if let Some(recorder) = &self.recorder {
            recorder.record(QueryEvent::new(
                asker.client,
                asker.transport,
                path,
                key,
                wire::rcode(&resp),
                entry,
                elapsed,
            ));
        }
        resp
    }

    /// `None`: drop the message without replying.
    pub async fn handle(
        self: &Arc<Self>,
        msg: &[u8],
        transport: Transport,
        client: IpAddr,
    ) -> Option<Vec<u8>> {
        match self.try_fast(msg, transport, client) {
            Fast::Done(resp) => return Some(resp),
            Fast::Drop => return None,
            Fast::Slow => {}
        }
        let asker = Asker {
            transport,
            client,
            start: Instant::now(),
        };
        let q = wire::parse_query(msg).ok()?;
        let mut buf = [0u8; MAX_KEY_LEN];
        let key: Key = q.key(&mut buf).into();

        let (path, entry) = match self.lookup(&key, asker.start) {
            Lookup::Fresh { entry, .. } => (DnsPath::Cache, Some(entry)),
            Lookup::Stale(stale) => {
                let refreshed =
                    tokio::time::timeout(self.stale_refresh_timeout, self.fetch(key.clone())).await;
                match refreshed {
                    Ok(Some(entry)) => (DnsPath::Resolved, Some(entry)),
                    _ => (DnsPath::Stale, Some(stale)),
                }
            }
            Lookup::Miss => match self.fetch(key.clone()).await {
                Some(entry) => (DnsPath::Resolved, Some(entry)),
                None => (DnsPath::Failed, None),
            },
        };
        let resp = match (&entry, path) {
            (Some(stale), DnsPath::Stale) => stale.render(&q, Instant::now(), Some(self.stale_ttl)),
            (Some(entry), _) => entry.render(&q, Instant::now(), None),
            (None, _) => wire::error_response(msg, Some(q.question()), wire::RCODE_SERVFAIL),
        };
        let resp = finish(resp, &q, transport);
        Some(self.answered(&asker, path, resp, &key, entry.as_deref()))
    }

    /// Answers decided before the domain feeds changed count as expired: they are decided again,
    /// usually from the kept upstream answer.
    fn lookup(&self, key: &[u8], now: Instant) -> Lookup {
        let lookup = self.cache.get(key, now);
        if let Lookup::Fresh { entry, .. } = &lookup
            && let Some(policy) = &self.policy
            && entry.epoch().is_some_and(|e| e != policy.domains_epoch())
        {
            return Lookup::Stale(entry.clone());
        }
        lookup
    }

    async fn fetch(&self, key: Key) -> Option<Arc<Entry>> {
        self.flights.run(key.clone(), || self.resolve(&key)).await
    }

    async fn resolve(&self, key: &Key) -> Option<Arc<Entry>> {
        let qtype = wire::key_qtype(key);
        // Read before deciding, so a change while deciding is caught by the next query.
        let epoch = self
            .policy
            .as_ref()
            .filter(|_| policy::applies_to(qtype))
            .map(Policy::domains_epoch);
        let upstream = self.upstream_answer(key, qtype);
        // Derived types need the A decision for the same name; resolve both at once.
        let (raw, a_applied) = match &self.policy {
            Some(_) if policy::is_derived_type(qtype) => {
                let a_key = wire::key_with_qtype(key, wire::TYPE_A);
                let (raw, a_entry) = tokio::join!(upstream, self.entry_for(a_key));
                (raw, a_entry.map(|e| e.applied()))
            }
            _ => (upstream.await, None),
        };
        let (raw, origin) = raw
            .inspect_err(|e| {
                METRICS.upstream_failed();
                warn!(error = %e, "upstream resolution failed");
            })
            .ok()?;
        let matches =
            wire::parse_response(&raw).is_some_and(|info| wire::question_matches(&raw, &info, key));
        if !matches {
            warn!("upstream response does not match the question");
            return None;
        }

        let (msg, applied) = match (&self.policy, qtype, a_applied) {
            (Some(p), wire::TYPE_A, _) => p.apply_a(&wire::key_name(key), raw).await,
            (Some(p), _, Some(a)) => p.apply_derived(raw, a),
            _ => (raw, Applied::default()),
        };
        let mut entry =
            Entry::build(key, &msg, &self.cache_cfg, Instant::now(), applied)?.with_origin(origin);
        if let Some(epoch) = epoch {
            entry = entry.with_epoch(epoch);
        }
        let entry = Arc::new(entry);
        self.cache.insert(key.clone(), entry.clone());
        Some(entry)
    }

    async fn upstream_answer(&self, key: &Key, qtype: u16) -> anyhow::Result<(Vec<u8>, Origin)> {
        let keep = self.policy.is_some() && policy::applies_to(qtype);
        if keep && let Lookup::Fresh { entry, .. } = self.upstream_answers.get(key, Instant::now())
        {
            return Ok((entry.aged(Instant::now(), None), Origin::default()));
        }
        let start = Instant::now();
        let (raw, server) = self.upstream.query(wire::upstream_query(key)).await?;
        let origin = Origin {
            upstream: Some(server),
            upstream_time: start.elapsed(),
        };
        if keep
            && let Some(entry) = Entry::build(
                key,
                &raw,
                &self.cache_cfg,
                Instant::now(),
                Applied::default(),
            )
        {
            self.upstream_answers.insert(key.clone(), Arc::new(entry));
        }
        Ok((raw, origin))
    }

    /// Boxed because resolving a derived type resolves the A record through this same path.
    fn entry_for(&self, key: Key) -> Pin<Box<dyn Future<Output = Option<Arc<Entry>>> + Send + '_>> {
        Box::pin(async move {
            match self.lookup(&key, Instant::now()) {
                Lookup::Fresh { entry, .. } => Some(entry),
                _ => self.fetch(key).await,
            }
        })
    }

    fn spawn_refresh(self: &Arc<Self>, key: &[u8]) {
        let key: Key = key.into();
        if self.flights.is_running(&key) {
            return;
        }
        let this = Arc::clone(self);
        tokio::spawn(async move {
            this.fetch(key).await;
        });
    }
}

struct Asker {
    transport: Transport,
    client: IpAddr,
    start: Instant,
}

fn error_for(msg: &[u8], err: ParseError) -> Option<Vec<u8>> {
    match err {
        ParseError::Short | ParseError::NotQuery => None,
        ParseError::Opcode => Some(wire::error_response(msg, None, wire::RCODE_NOTIMP)),
        ParseError::Malformed => Some(wire::error_response(msg, None, wire::RCODE_FORMERR)),
    }
}

fn finish(resp: Vec<u8>, q: &Query<'_>, transport: Transport) -> Vec<u8> {
    if transport == Transport::Udp && resp.len() > q.udp_limit {
        wire::truncated(&resp, q.question())
    } else {
        resp
    }
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use tokio::net::TcpListener;

    use super::*;
    use crate::config::{
        CandidatesConfig, Config, ProbeConfig, RerouteConfig, UpstreamConfig, UpstreamServer,
    };
    use crate::events::Recorder;
    use crate::feed::FeedKind;
    use crate::feed::testutil::{FeedServer, feed_of};
    use crate::proxy::Proxy;
    use crate::routes::RouteTable;
    use crate::wire::testutil::*;

    const CLIENT: IpAddr = IpAddr::V4(Ipv4Addr::LOCALHOST);

    fn resolver() -> Arc<Resolver> {
        let cfg = Config::default();
        Arc::new(Resolver::new(
            Upstream::new(&cfg.upstream).unwrap(),
            None,
            &cfg.cache,
        ))
    }

    fn seed(r: &Resolver, name: &str, ips: &[[u8; 4]]) {
        let key = [encode_name(name), vec![0, 1, 0, 1]].concat();
        let raw = a_response(name, ips, 300);
        let entry =
            Entry::build(&key, &raw, &r.cache_cfg, Instant::now(), Applied::default()).unwrap();
        r.cache.insert(key.into_boxed_slice(), Arc::new(entry));
    }

    /// What recording a query event costs a cache hit:
    /// `cargo test --release --lib -- --ignored --nocapture fast_path_cost`.
    #[tokio::test(flavor = "multi_thread")]
    #[ignore = "benchmark"]
    async fn fast_path_cost() {
        const HITS: u32 = 500_000;
        let cfg = Config::default();
        let (recorder, rx) = Recorder::channel(8_192);
        let stats = Arc::new(crate::stats::Stats::new(Vec::new(), 10_000, 10));
        tokio::spawn(stats.clone().collect(rx));
        let plain = resolver();
        let recorded = Arc::new(
            Resolver::new(Upstream::new(&cfg.upstream).unwrap(), None, &cfg.cache)
                .with_recorder(recorder),
        );
        let req = query(1, "example.com", 1, None);
        for r in [&plain, &recorded] {
            seed(r, "example.com", &[[1, 2, 3, 4]]);
        }
        let dropped = METRICS.snapshot().events_dropped;
        for (label, r) in [
            ("without", &plain),
            ("with", &recorded),
            ("without", &plain),
        ] {
            let start = Instant::now();
            for _ in 0..HITS {
                assert!(matches!(
                    r.try_fast(&req, Transport::Udp, CLIENT),
                    Fast::Done(_)
                ));
            }
            let per_hit = start.elapsed() / HITS;
            println!("cache hit {label} the query log: {per_hit:?}");
        }
        let dropped = METRICS.snapshot().events_dropped - dropped;
        println!("events dropped because the queue was full: {dropped} of {HITS}");
    }

    #[tokio::test]
    async fn cache_hit_is_served_on_fast_path() {
        let r = resolver();
        seed(&r, "example.com", &[[1, 2, 3, 4]]);
        let req = query(0x4242, "example.com", 1, None);
        let Fast::Done(resp) = r.try_fast(&req, Transport::Udp, CLIENT) else {
            panic!("expected a cache hit")
        };
        assert_eq!(&resp[0..2], &[0x42, 0x42]);
        assert_eq!(wire::rcode(&resp), wire::RCODE_NOERROR);
    }

    #[tokio::test]
    async fn miss_goes_to_slow_path() {
        let r = resolver();
        let req = query(1, "example.com", 1, None);
        assert!(matches!(
            r.try_fast(&req, Transport::Udp, CLIENT),
            Fast::Slow
        ));
    }

    #[tokio::test]
    async fn canary_gets_nxdomain() {
        let r = resolver();
        let req = query(7, "use-application-dns.net", 1, None);
        let Fast::Done(resp) = r.try_fast(&req, Transport::Udp, CLIENT) else {
            panic!()
        };
        assert_eq!(wire::rcode(&resp), wire::RCODE_NXDOMAIN);
    }

    #[tokio::test]
    async fn malformed_and_responses() {
        let r = resolver();
        let mut req = query(7, "a.b", 1, None);
        req[5] = 0; // no question
        let Fast::Done(resp) = r.try_fast(&req, Transport::Udp, CLIENT) else {
            panic!()
        };
        assert_eq!(wire::rcode(&resp), wire::RCODE_FORMERR);

        let mut req = query(7, "a.b", 1, None);
        req[2] |= 0x80;
        assert!(matches!(
            r.try_fast(&req, Transport::Udp, CLIENT),
            Fast::Drop
        ));
        assert!(matches!(
            r.try_fast(&[1, 2, 3], Transport::Udp, CLIENT),
            Fast::Drop
        ));
    }

    #[tokio::test]
    async fn large_udp_response_is_truncated_but_not_over_tcp() {
        let r = resolver();
        let ips: Vec<[u8; 4]> = (0..40).map(|i| [10, 0, 0, i]).collect();
        seed(&r, "big.example", &ips);
        let req = query(1, "big.example", 1, None);
        let Fast::Done(udp) = r.try_fast(&req, Transport::Udp, CLIENT) else {
            panic!()
        };
        assert_eq!(udp[2] & 0x02, 0x02);
        assert!(udp.len() <= 512);
        let Fast::Done(tcp) = r.try_fast(&req, Transport::Tcp, CLIENT) else {
            panic!()
        };
        assert_eq!(tcp[2] & 0x02, 0);
        assert!(tcp.len() > 512);

        let req = query(1, "big.example", 1, Some(1232));
        let Fast::Done(edns) = r.try_fast(&req, Transport::Udp, CLIENT) else {
            panic!()
        };
        assert_eq!(edns[2] & 0x02, 0);
    }

    const REDIRECT: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 53);

    /// Resolver with rerouting enabled whose upstream is unreachable, so every answer must come
    /// from what the test seeds. 127.0.0.1 is reachable, the feed starts with no block.
    struct Rerouting {
        resolver: Arc<Resolver>,
        feed_server: FeedServer,
        domain_server: FeedServer,
        feed: Arc<crate::feed::Feed>,
        _listener: TcpListener,
    }

    async fn rerouting(answer_ttl: u32) -> Rerouting {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let upstream = Upstream::new(&UpstreamConfig {
            timeout: Duration::from_millis(300),
            servers: vec![UpstreamServer {
                url: "https://upstream.invalid/dns-query".into(),
                bootstrap: vec!["127.0.0.1:1".parse().unwrap()],
            }],
            ..Default::default()
        })
        .unwrap();
        let feed_server = FeedServer::start("").await;
        let domain_server = FeedServer::start("").await;
        let feed = Arc::new(feed_of(
            &[
                (feed_server.url(), FeedKind::Ips),
                (domain_server.url(), FeedKind::Domains),
            ],
            600,
        ));
        feed.refresh().await.unwrap();
        let proxy = Proxy::new(
            "127.0.0.1:1",
            None,
            Duration::from_secs(1),
            "127.0.0.1:1".parse().unwrap(),
        );
        proxy.set_healthy(true);
        let cfg = Config {
            candidates: CandidatesConfig {
                ranges: vec!["127.0.0.0/8".into()],
                ..Default::default()
            },
            probe: ProbeConfig {
                ports: vec![listener.local_addr().unwrap().port()],
                ..Default::default()
            },
            reroute: RerouteConfig {
                answer_ttl,
                ..Default::default()
            },
            ..Default::default()
        };
        let policy = Policy::new(
            &cfg,
            REDIRECT,
            Arc::new(RouteTable::new(Duration::from_secs(60))),
            Arc::new(proxy),
            Some(feed.clone()),
        )
        .unwrap();
        let resolver = Arc::new(Resolver::new(
            upstream,
            Some(policy),
            &CacheConfig::default(),
        ));
        Rerouting {
            resolver,
            feed_server,
            domain_server,
            feed,
            _listener: listener,
        }
    }

    fn seed_upstream(r: &Resolver, name: &str, ips: &[[u8; 4]], ttl: u32) {
        let key = [encode_name(name), vec![0, 1, 0, 1]].concat();
        let raw = a_response(name, ips, ttl);
        let entry =
            Entry::build(&key, &raw, &r.cache_cfg, Instant::now(), Applied::default()).unwrap();
        r.upstream_answers
            .insert(key.into_boxed_slice(), Arc::new(entry));
    }

    fn answer(resp: &[u8]) -> (Vec<Ipv4Addr>, u32) {
        let info = wire::parse_response(resp).unwrap();
        let ttl = info
            .records
            .iter()
            .filter(|r| r.rtype != wire::TYPE_OPT)
            .map(|r| r.ttl)
            .min()
            .unwrap_or(0);
        (wire::a_addresses(resp, &info), ttl)
    }

    #[tokio::test]
    async fn policy_is_reapplied_without_asking_the_upstream() {
        let t = rerouting(1).await;
        seed_upstream(&t.resolver, "example.test", &[[127, 0, 0, 1]], 300);
        let query = query(1, "example.test", wire::TYPE_A, None);

        let first = t
            .resolver
            .handle(&query, Transport::Udp, CLIENT)
            .await
            .unwrap();
        assert_eq!(answer(&first), (vec![Ipv4Addr::LOCALHOST], 1));

        // The served answer expires, the upstream one does not: still answered, upstream down.
        tokio::time::sleep(Duration::from_millis(1100)).await;
        let second = t
            .resolver
            .handle(&query, Transport::Udp, CLIENT)
            .await
            .unwrap();
        assert_eq!(wire::rcode(&second), wire::RCODE_NOERROR);
        // A served-stale answer would carry stale_ttl (30 s) instead of a fresh 1 s.
        assert_eq!(answer(&second), (vec![Ipv4Addr::LOCALHOST], 1));
    }

    /// A caching DNS server in front of dienes, like AdGuard Home: it keeps each answer for the
    /// TTL dienes served and only asks again once it expires.
    struct FrontCache {
        stored: Option<(Vec<u8>, Instant)>,
    }

    impl FrontCache {
        async fn ask(&mut self, resolver: &Arc<Resolver>, name: &str) -> Vec<u8> {
            if let Some((resp, expires)) = &self.stored
                && Instant::now() < *expires
            {
                return resp.clone();
            }
            let resp = resolver
                .handle(&query(1, name, wire::TYPE_A, None), Transport::Udp, CLIENT)
                .await
                .unwrap();
            let ttl = Duration::from_secs(answer(&resp).1.into());
            self.stored = Some((resp.clone(), Instant::now() + ttl));
            resp
        }
    }

    #[tokio::test]
    async fn a_cache_in_front_sees_a_new_block_within_the_served_ttl() {
        let t = rerouting(1).await;
        seed_upstream(&t.resolver, "example.test", &[[127, 0, 0, 1]], 300);
        let mut front = FrontCache { stored: None };

        assert_eq!(
            answer(&front.ask(&t.resolver, "example.test").await).0,
            [Ipv4Addr::LOCALHOST]
        );

        let block_start = Instant::now();
        t.feed_server.set("127.0.0.1\n");
        t.feed.refresh().await.unwrap();
        let rerouted = loop {
            let ips = answer(&front.ask(&t.resolver, "example.test").await).0;
            if ips == [REDIRECT] {
                break block_start.elapsed();
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        };
        assert!(rerouted <= Duration::from_millis(1500), "took {rerouted:?}");
    }

    #[tokio::test]
    async fn a_name_added_to_a_domain_feed_is_decided_again_without_the_upstream() {
        let t = rerouting(60).await;
        seed_upstream(&t.resolver, "example.test", &[[10, 0, 0, 1]], 300);
        let query = query(1, "example.test", wire::TYPE_A, None);

        let first = t
            .resolver
            .handle(&query, Transport::Udp, CLIENT)
            .await
            .unwrap();
        assert_eq!(answer(&first), (vec![Ipv4Addr::new(10, 0, 0, 1)], 300));

        t.domain_server.set("example.test\n");
        t.feed.refresh().await.unwrap();
        let second = t
            .resolver
            .handle(&query, Transport::Udp, CLIENT)
            .await
            .unwrap();
        assert_eq!(answer(&second), (vec![REDIRECT], 60));
    }
}
