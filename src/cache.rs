//! Response cache: stores the ready-to-send message and the positions of its TTLs, so a hit
//! only copies bytes and rewrites the ID, the question and the TTLs.

use std::net::Ipv4Addr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use moka::Expiry;
use moka::sync::Cache;

use crate::config::CacheConfig;
use crate::policy::Applied;
use crate::wire::{self, Query, RCODE_NOERROR, RCODE_NXDOMAIN, Section, TYPE_OPT, TYPE_SOA};

pub type Key = Box<[u8]>;

/// Where the answer behind an entry came from.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct Origin {
    /// Index of the upstream that won the race; `None` when the kept upstream answer was reused.
    pub upstream: Option<u8>,
    /// Time spent getting the upstream answer.
    pub upstream_time: Duration,
}

#[derive(Debug)]
pub struct Entry {
    wire: Box<[u8]>,
    question_end: usize,
    /// (offset, original TTL) of every record except OPT.
    ttls: Box<[(usize, u32)]>,
    stored_at: Instant,
    /// Cache lifetime (0 = not cacheable).
    ttl: Duration,
    applied: Applied,
    /// Domain-feed epoch the policy decided this answer under, if it applies to its type.
    epoch: Option<u64>,
    origin: Origin,
    /// A records of the answer, as served.
    addresses: Box<[Ipv4Addr]>,
}

impl Entry {
    pub fn build(
        key: &[u8],
        raw: &[u8],
        cfg: &CacheConfig,
        now: Instant,
        applied: Applied,
    ) -> Option<Self> {
        let msg = wire::normalize_edns(raw).unwrap_or_else(|| raw.to_vec());
        let info = wire::parse_response(&msg)?;
        if !wire::question_matches(&msg, &info, key) {
            return None;
        }
        let cap = applied.ttl_cap.unwrap_or(u32::MAX);
        let ttl = cache_ttl(&msg, &info, cfg).min(cap);
        let ttls = info
            .records
            .iter()
            .filter(|r| r.rtype != TYPE_OPT)
            .map(|r| (r.ttl_offset, r.ttl.min(cap)))
            .collect();
        let addresses = wire::a_addresses(&msg, &info).into_boxed_slice();
        Some(Self {
            wire: msg.into_boxed_slice(),
            question_end: info.question_end,
            ttls,
            stored_at: now,
            ttl: Duration::from_secs(ttl.into()),
            applied,
            epoch: None,
            origin: Origin::default(),
            addresses,
        })
    }

    pub fn with_origin(self, origin: Origin) -> Self {
        Self { origin, ..self }
    }

    pub fn origin(&self) -> Origin {
        self.origin
    }

    pub fn addresses(&self) -> &[Ipv4Addr] {
        &self.addresses
    }

    pub fn with_epoch(self, epoch: u64) -> Self {
        Self {
            epoch: Some(epoch),
            ..self
        }
    }

    pub fn epoch(&self) -> Option<u64> {
        self.epoch
    }

    pub fn cacheable(&self) -> bool {
        !self.ttl.is_zero()
    }

    pub fn rcode(&self) -> u8 {
        wire::rcode(&self.wire)
    }

    pub fn applied(&self) -> Applied {
        self.applied
    }

    pub fn render(&self, q: &Query<'_>, now: Instant, stale_ttl: Option<u32>) -> Vec<u8> {
        let mut out = self.aged(now, stale_ttl);
        out[0..2].copy_from_slice(&q.msg[0..2]);
        out[2] = (out[2] & !0x01) | (q.msg[2] & 0x01);
        if self.question_end == q.question_end {
            out[wire::HEADER_LEN..q.question_end].copy_from_slice(q.question());
        }
        out
    }

    /// The stored message with its TTLs reduced by the time spent in cache.
    pub fn aged(&self, now: Instant, stale_ttl: Option<u32>) -> Vec<u8> {
        let mut out = self.wire.to_vec();
        let elapsed = now.saturating_duration_since(self.stored_at).as_secs();
        let elapsed = u32::try_from(elapsed).unwrap_or(u32::MAX);
        for &(offset, original) in &self.ttls {
            let ttl = stale_ttl.unwrap_or_else(|| original.saturating_sub(elapsed));
            out[offset..offset + 4].copy_from_slice(&ttl.to_be_bytes());
        }
        out
    }
}

/// Negative answers are cached for the SOA TTL capped by its minimum field (RFC 2308).
fn cache_ttl(msg: &[u8], info: &wire::ResponseInfo, cfg: &CacheConfig) -> u32 {
    match info.rcode {
        RCODE_NOERROR => {
            let min = info
                .records
                .iter()
                .filter(|r| r.section == Section::Answer)
                .map(|r| r.ttl)
                .min();
            match min {
                Some(ttl) => ttl.clamp(cfg.min_ttl, cfg.max_ttl.max(cfg.min_ttl)),
                None => negative_ttl(msg, info, cfg),
            }
        }
        RCODE_NXDOMAIN => negative_ttl(msg, info, cfg),
        _ => 0,
    }
}

fn negative_ttl(msg: &[u8], info: &wire::ResponseInfo, cfg: &CacheConfig) -> u32 {
    let soa = info
        .records
        .iter()
        .find(|r| r.section == Section::Authority && r.rtype == TYPE_SOA && r.rdata.len() >= 22);
    let ttl = match soa {
        Some(r) => {
            let min_pos = r.rdata.end - 4;
            let minimum = u32::from_be_bytes(msg[min_pos..r.rdata.end].try_into().unwrap());
            r.ttl.min(minimum)
        }
        None => cfg.negative_default_ttl,
    };
    ttl.min(cfg.negative_max_ttl).max(cfg.min_ttl)
}

#[derive(Debug)]
pub enum Lookup {
    Fresh { entry: Arc<Entry>, prefetch: bool },
    Stale(Arc<Entry>),
    Miss,
}

struct EntryExpiry {
    stale_window: Duration,
}

impl Expiry<Key, Arc<Entry>> for EntryExpiry {
    fn expire_after_create(
        &self,
        _key: &Key,
        value: &Arc<Entry>,
        _now: Instant,
    ) -> Option<Duration> {
        Some(value.ttl + self.stale_window)
    }

    fn expire_after_update(
        &self,
        _key: &Key,
        value: &Arc<Entry>,
        _now: Instant,
        _current: Option<Duration>,
    ) -> Option<Duration> {
        Some(value.ttl + self.stale_window)
    }
}

pub struct DnsCache {
    inner: Cache<Key, Arc<Entry>>,
    prefetch_threshold: f64,
    prefetch_min_ttl: Duration,
}

impl DnsCache {
    pub fn new(cfg: &CacheConfig) -> Self {
        let inner = Cache::builder()
            .max_capacity(cfg.max_entries)
            .expire_after(EntryExpiry {
                stale_window: Duration::from_secs(cfg.stale_window_secs),
            })
            .build();
        Self {
            inner,
            prefetch_threshold: cfg.prefetch_threshold,
            prefetch_min_ttl: Duration::from_secs(cfg.prefetch_min_ttl.into()),
        }
    }

    pub fn get(&self, key: &[u8], now: Instant) -> Lookup {
        let Some(entry) = self.inner.get(key) else {
            return Lookup::Miss;
        };
        let age = now.saturating_duration_since(entry.stored_at);
        if age >= entry.ttl {
            return Lookup::Stale(entry);
        }
        let remaining = entry.ttl - age;
        let prefetch = entry.ttl >= self.prefetch_min_ttl
            && remaining.as_secs_f64() < entry.ttl.as_secs_f64() * self.prefetch_threshold;
        Lookup::Fresh { entry, prefetch }
    }

    pub fn insert(&self, key: Key, entry: Arc<Entry>) {
        if entry.cacheable() {
            self.inner.insert(key, entry);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wire::testutil::*;
    use crate::wire::{MAX_KEY_LEN, parse_query, parse_response};

    fn build(key: &[u8], raw: &[u8], cfg: &CacheConfig, now: Instant) -> Option<Entry> {
        Entry::build(key, raw, cfg, now, Applied::default())
    }

    fn key_of(name: &str) -> Vec<u8> {
        [encode_name(name), vec![0, 1, 0, 1]].concat()
    }

    #[test]
    fn positive_ttl_is_min_answer_ttl() {
        let mut raw = a_response("example.com", &[[1, 1, 1, 1], [2, 2, 2, 2]], 300);
        let info = parse_response(&raw).unwrap();
        let off = info.records[1].ttl_offset;
        raw[off..off + 4].copy_from_slice(&120u32.to_be_bytes());
        let e = build(
            &key_of("example.com"),
            &raw,
            &CacheConfig::default(),
            Instant::now(),
        )
        .unwrap();
        assert_eq!(e.ttl, Duration::from_secs(120));
    }

    #[test]
    fn positive_ttl_is_clamped() {
        let cfg = CacheConfig {
            min_ttl: 30,
            max_ttl: 3600,
            ..Default::default()
        };
        let raw = a_response("example.com", &[[1, 1, 1, 1]], 5);
        let e = build(&key_of("example.com"), &raw, &cfg, Instant::now()).unwrap();
        assert_eq!(e.ttl, Duration::from_secs(30));
        let raw = a_response("example.com", &[[1, 1, 1, 1]], 999_999);
        let e = build(&key_of("example.com"), &raw, &cfg, Instant::now()).unwrap();
        assert_eq!(e.ttl, Duration::from_secs(3600));
    }

    #[test]
    fn negative_ttl_uses_soa_minimum() {
        let raw = nxdomain_response("nope.example", 900, 60);
        let e = build(
            &key_of("nope.example"),
            &raw,
            &CacheConfig::default(),
            Instant::now(),
        )
        .unwrap();
        assert_eq!(e.ttl, Duration::from_secs(60));
        let raw = nxdomain_response("nope.example", 900, 3600);
        let e = build(
            &key_of("nope.example"),
            &raw,
            &CacheConfig::default(),
            Instant::now(),
        )
        .unwrap();
        assert_eq!(e.ttl, Duration::from_secs(300)); // capped by negative_max_ttl
    }

    #[test]
    fn servfail_is_not_cacheable() {
        let mut raw = a_response("example.com", &[], 0);
        raw[3] = (raw[3] & 0xF0) | wire::RCODE_SERVFAIL;
        let e = build(
            &key_of("example.com"),
            &raw,
            &CacheConfig::default(),
            Instant::now(),
        )
        .unwrap();
        assert!(!e.cacheable());
    }

    #[test]
    fn mismatched_question_is_rejected() {
        let raw = a_response("example.org", &[[1, 1, 1, 1]], 60);
        assert!(
            build(
                &key_of("example.com"),
                &raw,
                &CacheConfig::default(),
                Instant::now()
            )
            .is_none()
        );
    }

    #[test]
    fn render_rewrites_id_question_rd_and_ttl() {
        let t0 = Instant::now();
        let raw = a_response("example.com", &[[1, 2, 3, 4]], 300);
        let e = build(&key_of("example.com"), &raw, &CacheConfig::default(), t0).unwrap();

        let mut req = query(0xABCD, "ExAmPlE.com", 1, None);
        req[2] = 0x00; // no RD
        let q = parse_query(&req).unwrap();
        let out = e.render(&q, t0 + Duration::from_secs(100), None);

        assert_eq!(&out[0..2], &[0xAB, 0xCD]);
        assert_eq!(out[2] & 0x01, 0);
        assert_eq!(&out[12..q.question_end], q.question());
        let info = parse_response(&out).unwrap();
        assert_eq!(info.records[0].ttl, 200);
        assert_eq!(info.records[1].rtype, TYPE_OPT);
        assert_eq!(info.records[1].ttl, 0); // OPT is left untouched

        let stale = e.render(&q, t0 + Duration::from_secs(1000), Some(30));
        assert_eq!(parse_response(&stale).unwrap().records[0].ttl, 30);
    }

    #[test]
    fn policy_cap_limits_entry_and_record_ttls() {
        let t0 = Instant::now();
        let raw = a_response("example.com", &[[1, 2, 3, 4]], 300);
        let applied = Applied {
            ttl_cap: Some(60),
            ..Applied::default()
        };
        let key = key_of("example.com");
        let e = Entry::build(&key, &raw, &CacheConfig::default(), t0, applied).unwrap();
        assert_eq!(e.ttl, Duration::from_secs(60));
        assert_eq!(e.applied(), applied);
        assert_eq!(e.addresses(), [std::net::Ipv4Addr::new(1, 2, 3, 4)]);
        let req = query(1, "example.com", 1, None);
        let out = e.render(&parse_query(&req).unwrap(), t0, None);
        assert_eq!(parse_response(&out).unwrap().records[0].ttl, 60);
    }

    #[test]
    fn lookup_states() {
        let cache = DnsCache::new(&CacheConfig::default());
        let t0 = Instant::now();
        let key = key_of("example.com");
        assert!(matches!(cache.get(&key, t0), Lookup::Miss));

        let raw = a_response("example.com", &[[1, 2, 3, 4]], 100);
        let e = Arc::new(build(&key, &raw, &CacheConfig::default(), t0).unwrap());
        cache.insert(key.clone().into_boxed_slice(), e);

        assert!(matches!(
            cache.get(&key, t0 + Duration::from_secs(10)),
            Lookup::Fresh {
                prefetch: false,
                ..
            }
        ));
        assert!(matches!(
            cache.get(&key, t0 + Duration::from_secs(95)),
            Lookup::Fresh { prefetch: true, .. }
        ));
        assert!(matches!(
            cache.get(&key, t0 + Duration::from_secs(100)),
            Lookup::Stale(_)
        ));
    }

    #[test]
    fn key_from_query_hits_entry_stored_with_lowercase() {
        let cache = DnsCache::new(&CacheConfig::default());
        let t0 = Instant::now();
        let key = key_of("example.com");
        let raw = a_response("example.com", &[[1, 2, 3, 4]], 100);
        cache.insert(
            key.clone().into_boxed_slice(),
            Arc::new(build(&key, &raw, &CacheConfig::default(), t0).unwrap()),
        );

        let req = query(1, "EXAMPLE.com", 1, None);
        let q = parse_query(&req).unwrap();
        let mut buf = [0u8; MAX_KEY_LEN];
        assert!(matches!(
            cache.get(q.key(&mut buf), t0),
            Lookup::Fresh { .. }
        ));
    }
}
