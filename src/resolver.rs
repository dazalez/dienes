use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::time::{Duration, Instant};

use tracing::warn;

use crate::cache::{DnsCache, Entry, Key, Lookup};
use crate::config::CacheConfig;
use crate::policy::{self, Applied, Policy};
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
    upstream: Upstream,
    flights: SingleFlight<Key, Option<Arc<Entry>>>,
    policy: Option<Policy>,
    stale_ttl: u32,
    stale_refresh_timeout: Duration,
    cache_cfg: CacheConfig,
}

impl Resolver {
    pub fn new(upstream: Upstream, policy: Option<Policy>, cfg: &CacheConfig) -> Self {
        Self {
            cache: DnsCache::new(cfg),
            upstream,
            flights: SingleFlight::default(),
            policy,
            stale_ttl: cfg.stale_ttl,
            stale_refresh_timeout: Duration::from_millis(cfg.stale_refresh_timeout_ms),
            cache_cfg: cfg.clone(),
        }
    }

    pub fn upstream(&self) -> &Upstream {
        &self.upstream
    }

    pub fn policy(&self) -> Option<&Policy> {
        self.policy.as_ref()
    }

    pub fn try_fast(self: &Arc<Self>, msg: &[u8], transport: Transport) -> Fast {
        let q = match wire::parse_query(msg) {
            Ok(q) => q,
            Err(e) => return error_for(msg, e).map_or(Fast::Drop, Fast::Done),
        };
        let mut buf = [0u8; MAX_KEY_LEN];
        let key = q.key(&mut buf);
        if wire::is_canary(key) {
            return Fast::Done(wire::error_response(
                msg,
                Some(q.question()),
                wire::RCODE_NXDOMAIN,
            ));
        }
        let now = Instant::now();
        match self.cache.get(key, now) {
            Lookup::Fresh { entry, prefetch } => {
                if prefetch {
                    self.spawn_refresh(key);
                }
                Fast::Done(finish(entry.render(&q, now, None), &q, transport))
            }
            Lookup::Stale(_) | Lookup::Miss => Fast::Slow,
        }
    }

    /// `None`: drop the message without replying.
    pub async fn handle(self: &Arc<Self>, msg: &[u8], transport: Transport) -> Option<Vec<u8>> {
        match self.try_fast(msg, transport) {
            Fast::Done(resp) => return Some(resp),
            Fast::Drop => return None,
            Fast::Slow => {}
        }
        let q = wire::parse_query(msg).ok()?;
        let mut buf = [0u8; MAX_KEY_LEN];
        let key: Key = q.key(&mut buf).into();

        let resp = match self.cache.get(&key, Instant::now()) {
            Lookup::Fresh { entry, .. } => entry.render(&q, Instant::now(), None),
            Lookup::Stale(stale) => {
                let refreshed =
                    tokio::time::timeout(self.stale_refresh_timeout, self.fetch(key)).await;
                match refreshed {
                    Ok(Some(entry)) => entry.render(&q, Instant::now(), None),
                    _ => stale.render(&q, Instant::now(), Some(self.stale_ttl)),
                }
            }
            Lookup::Miss => match self.fetch(key).await {
                Some(entry) => entry.render(&q, Instant::now(), None),
                None => wire::error_response(msg, Some(q.question()), wire::RCODE_SERVFAIL),
            },
        };
        Some(finish(resp, &q, transport))
    }

    async fn fetch(&self, key: Key) -> Option<Arc<Entry>> {
        self.flights.run(key.clone(), || self.resolve(&key)).await
    }

    async fn resolve(&self, key: &Key) -> Option<Arc<Entry>> {
        let qtype = wire::key_qtype(key);
        let upstream = self.upstream.query(wire::upstream_query(key));
        // Derived types need the A decision for the same name; resolve both at once.
        let (raw, a_applied) = match &self.policy {
            Some(_) if policy::is_derived_type(qtype) => {
                let a_key = wire::key_with_qtype(key, wire::TYPE_A);
                let (raw, a_entry) = tokio::join!(upstream, self.entry_for(a_key));
                (raw, a_entry.map(|e| e.applied()))
            }
            _ => (upstream.await, None),
        };
        let raw = raw
            .inspect_err(|e| warn!(error = %e, "upstream resolution failed"))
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
        let entry = Arc::new(Entry::build(
            key,
            &msg,
            &self.cache_cfg,
            Instant::now(),
            applied,
        )?);
        self.cache.insert(key.clone(), entry.clone());
        Some(entry)
    }

    /// Boxed because resolving a derived type resolves the A record through this same path.
    fn entry_for(&self, key: Key) -> Pin<Box<dyn Future<Output = Option<Arc<Entry>>> + Send + '_>> {
        Box::pin(async move {
            match self.cache.get(&key, Instant::now()) {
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
    use super::*;
    use crate::config::Config;
    use crate::wire::testutil::*;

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

    #[tokio::test]
    async fn cache_hit_is_served_on_fast_path() {
        let r = resolver();
        seed(&r, "example.com", &[[1, 2, 3, 4]]);
        let req = query(0x4242, "example.com", 1, None);
        let Fast::Done(resp) = r.try_fast(&req, Transport::Udp) else {
            panic!("expected a cache hit")
        };
        assert_eq!(&resp[0..2], &[0x42, 0x42]);
        assert_eq!(wire::rcode(&resp), wire::RCODE_NOERROR);
    }

    #[tokio::test]
    async fn miss_goes_to_slow_path() {
        let r = resolver();
        let req = query(1, "example.com", 1, None);
        assert!(matches!(r.try_fast(&req, Transport::Udp), Fast::Slow));
    }

    #[tokio::test]
    async fn canary_gets_nxdomain() {
        let r = resolver();
        let req = query(7, "use-application-dns.net", 1, None);
        let Fast::Done(resp) = r.try_fast(&req, Transport::Udp) else {
            panic!()
        };
        assert_eq!(wire::rcode(&resp), wire::RCODE_NXDOMAIN);
    }

    #[tokio::test]
    async fn malformed_and_responses() {
        let r = resolver();
        let mut req = query(7, "a.b", 1, None);
        req[5] = 0; // no question
        let Fast::Done(resp) = r.try_fast(&req, Transport::Udp) else {
            panic!()
        };
        assert_eq!(wire::rcode(&resp), wire::RCODE_FORMERR);

        let mut req = query(7, "a.b", 1, None);
        req[2] |= 0x80;
        assert!(matches!(r.try_fast(&req, Transport::Udp), Fast::Drop));
        assert!(matches!(r.try_fast(&[1, 2, 3], Transport::Udp), Fast::Drop));
    }

    #[tokio::test]
    async fn large_udp_response_is_truncated_but_not_over_tcp() {
        let r = resolver();
        let ips: Vec<[u8; 4]> = (0..40).map(|i| [10, 0, 0, i]).collect();
        seed(&r, "big.example", &ips);
        let req = query(1, "big.example", 1, None);
        let Fast::Done(udp) = r.try_fast(&req, Transport::Udp) else {
            panic!()
        };
        assert_eq!(udp[2] & 0x02, 0x02);
        assert!(udp.len() <= 512);
        let Fast::Done(tcp) = r.try_fast(&req, Transport::Tcp) else {
            panic!()
        };
        assert_eq!(tcp[2] & 0x02, 0);
        assert!(tcp.len() > 512);

        let req = query(1, "big.example", 1, Some(1232));
        let Fast::Done(edns) = r.try_fast(&req, Transport::Udp) else {
            panic!()
        };
        assert_eq!(edns[2] & 0x02, 0);
    }
}
