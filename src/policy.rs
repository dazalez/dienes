use std::collections::HashSet;
use std::net::Ipv4Addr;
use std::sync::Arc;

use anyhow::Result;
use tracing::debug;

use crate::config::RerouteConfig;
use crate::detector::{Detector, Verdict};
use crate::domains::Domains;
use crate::feed::Feed;
use crate::metrics::METRICS;
use crate::proxy::Proxy;
use crate::routes::RouteTable;
use crate::wire::{self, RCODE_NOERROR, ResponseInfo};

/// What the policy did to an answer; it travels with the cache entry.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct Applied {
    /// The A answer was replaced (by the forwarder's address or by substitutes), so the other
    /// address types of the name must not be exposed.
    pub replaced: bool,
    pub ttl_cap: Option<u32>,
}

pub struct Policy {
    detector: Arc<Detector>,
    domains: Domains,
    feed: Option<Arc<Feed>>,
    routes: Arc<RouteTable>,
    proxy: Arc<Proxy>,
    redirect_ip: Ipv4Addr,
    answer_ttl: u32,
}

impl Policy {
    pub fn new(
        cfg: &RerouteConfig,
        redirect_ip: Ipv4Addr,
        routes: Arc<RouteTable>,
        proxy: Arc<Proxy>,
        feed: Option<Arc<Feed>>,
    ) -> Result<Self> {
        Ok(Self {
            detector: Arc::new(Detector::new(cfg, feed.clone(), Some(proxy.clone()))?),
            domains: Domains::parse(&cfg.domains)?,
            feed,
            routes,
            proxy,
            redirect_ip,
            answer_ttl: cfg.answer_ttl,
        })
    }

    /// Changes when the domain feeds may list new names: answers decided before must be
    /// decided again.
    pub fn domains_epoch(&self) -> u64 {
        self.feed.as_ref().map_or(0, |f| f.domains_epoch())
    }

    pub async fn apply_a(&self, name: &str, msg: Vec<u8>) -> (Vec<u8>, Applied) {
        let Some(info) = wire::parse_response(&msg).filter(|i| i.rcode == RCODE_NOERROR) else {
            return (msg, Applied::default());
        };
        let ips = wire::a_addresses(&msg, &info);
        if ips.is_empty() {
            return (msg, Applied::default());
        }
        let mut names = wire::cname_targets(&msg, &info);
        names.push(name.to_ascii_lowercase());
        let capped = Applied {
            replaced: false,
            ttl_cap: Some(self.answer_ttl),
        };

        if let Some(feed) = &self.feed
            && names.iter().any(|n| feed.lists_domain(n))
        {
            return self.reroute(name, &msg, &info, &ips, capped);
        }

        let named = names.iter().any(|n| self.domains.matches(n));
        let mut candidates: Vec<Ipv4Addr> = ips
            .iter()
            .copied()
            .filter(|&ip| named || self.detector.is_candidate(ip))
            .collect();
        candidates.sort_unstable();
        candidates.dedup();
        if candidates.is_empty() {
            return (msg, Applied::default());
        }

        let blocked: HashSet<Ipv4Addr> = self
            .detector
            .check_all(&candidates, named)
            .await
            .into_iter()
            .filter_map(|(ip, v)| (v == Verdict::Blocked).then_some(ip))
            .collect();
        if blocked.is_empty() {
            return (msg, capped);
        }

        if ips.iter().all(|ip| blocked.contains(ip)) {
            if let Some(substitutes) = self.reachable_substitutes(&ips).await {
                METRICS.answer_substituted();
                debug!(name, "substituting");
                let resp = wire::a_records_response(&msg, &info, &substitutes, self.answer_ttl);
                return (
                    resp,
                    Applied {
                        replaced: true,
                        ..capped
                    },
                );
            }
            return self.reroute(name, &msg, &info, &ips, capped);
        }

        let filtered = wire::filter_answers(&msg, &info, |r| {
            wire::a_address(&msg, r).is_none_or(|ip| !blocked.contains(&ip))
        });
        match filtered {
            Some(filtered) => {
                METRICS.answer_filtered();
                (filtered, capped)
            }
            None => (msg, capped),
        }
    }

    /// Points the name at the forwarder, unless the proxy is down: DNS never fails because of it.
    fn reroute(
        &self,
        name: &str,
        msg: &[u8],
        info: &ResponseInfo,
        ips: &[Ipv4Addr],
        capped: Applied,
    ) -> (Vec<u8>, Applied) {
        if !self.proxy.is_healthy() {
            return (msg.to_vec(), capped);
        }
        self.routes.insert(name, ips);
        METRICS.answer_rerouted();
        debug!(name, "rerouting");
        let resp = wire::a_records_response(msg, info, &[self.redirect_ip], self.answer_ttl);
        (
            resp,
            Applied {
                replaced: true,
                ..capped
            },
        )
    }

    async fn reachable_substitutes(&self, blocked: &[Ipv4Addr]) -> Option<Vec<Ipv4Addr>> {
        let mut substitutes: Vec<Ipv4Addr> = blocked
            .iter()
            .filter_map(|&ip| self.detector.substitute(ip))
            .collect();
        if substitutes.is_empty() {
            return None;
        }
        substitutes.sort_unstable();
        substitutes.dedup();
        let reachable: Vec<Ipv4Addr> = self
            .detector
            .check_all(&substitutes, true)
            .await
            .into_iter()
            .filter_map(|(ip, v)| (v == Verdict::Reachable).then_some(ip))
            .collect();
        (!reachable.is_empty()).then_some(reachable)
    }

    /// Applies the policy to an AAAA, HTTPS or SVCB answer, following the decision taken for the
    /// A answer of the same name: a replaced answer must not leak other addresses or ECH keys.
    pub fn apply_derived(&self, msg: Vec<u8>, a: Applied) -> (Vec<u8>, Applied) {
        match wire::parse_response(&msg) {
            Some(info) if a.replaced => (wire::nodata_response(&msg, &info), a),
            _ => (msg, a),
        }
    }
}

pub fn applies_to(qtype: u16) -> bool {
    qtype == wire::TYPE_A || is_derived_type(qtype)
}

pub fn is_derived_type(qtype: u16) -> bool {
    matches!(qtype, wire::TYPE_AAAA | wire::TYPE_HTTPS | wire::TYPE_SVCB)
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;
    use crate::config::{CandidateRange, FeedKind, SubstitutedRange};
    use crate::detector::testutil::loopback_detector;
    use crate::feed::testutil::{FeedServer, feed_of};
    use crate::wire::testutil::*;
    use crate::wire::{a_addresses, parse_response};

    const REDIRECT: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 53);

    async fn policy() -> (Policy, tokio::net::TcpListener) {
        let (detector, listener) = loopback_detector().await;
        let proxy = Proxy::new(
            "127.0.0.1:1",
            None,
            Duration::from_secs(1),
            "127.0.0.1:1".parse().unwrap(),
        );
        proxy.set_healthy(true);
        let policy = Policy {
            detector,
            domains: Domains::default(),
            feed: None,
            routes: Arc::new(RouteTable::new(Duration::from_secs(60))),
            proxy: Arc::new(proxy),
            redirect_ip: REDIRECT,
            answer_ttl: 60,
        };
        (policy, listener)
    }

    /// Like `policy()`, built from a configuration: 127.0.0.1 is reachable, other loopback
    /// addresses are blocked.
    async fn policy_with(
        mut cfg: RerouteConfig,
        feed: Option<Arc<Feed>>,
    ) -> (Policy, tokio::net::TcpListener) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        cfg.probe_port = listener.local_addr().unwrap().port();
        let proxy = Proxy::new(
            "127.0.0.1:1",
            None,
            Duration::from_secs(1),
            "127.0.0.1:1".parse().unwrap(),
        );
        proxy.set_healthy(true);
        let policy = Policy {
            // Without a proxy for control probes, unreachable means blocked rather than down.
            detector: Arc::new(Detector::new(&cfg, feed.clone(), None).unwrap()),
            domains: Domains::parse(&cfg.domains).unwrap(),
            feed,
            routes: Arc::new(RouteTable::new(Duration::from_secs(60))),
            proxy: Arc::new(proxy),
            redirect_ip: REDIRECT,
            answer_ttl: cfg.answer_ttl,
        };
        (policy, listener)
    }

    fn substituted(range: &str, substitute: [u8; 4]) -> CandidateRange {
        CandidateRange::Substituted(SubstitutedRange {
            range: range.into(),
            substitute: substitute.into(),
        })
    }

    fn ips(msg: &[u8]) -> Vec<Ipv4Addr> {
        a_addresses(msg, &parse_response(msg).unwrap())
    }

    #[tokio::test]
    async fn non_candidates_pass_untouched() {
        let (p, _l) = policy().await;
        let msg = a_response("example.com", &[[10, 0, 0, 1]], 300);
        let (out, applied) = p.apply_a("example.com", msg.clone()).await;
        assert_eq!(out, msg);
        assert_eq!(applied, Applied::default());
    }

    #[tokio::test]
    async fn reachable_candidates_are_kept_with_capped_ttl() {
        let (p, _l) = policy().await;
        let msg = a_response("example.com", &[[127, 0, 0, 1]], 300);
        let (out, applied) = p.apply_a("example.com", msg.clone()).await;
        assert_eq!(out, msg);
        assert_eq!(applied.ttl_cap, Some(60));
        assert!(!applied.replaced);
    }

    #[tokio::test]
    async fn blocked_ips_are_filtered_out_when_others_work() {
        let (p, _l) = policy().await;
        let msg = a_response(
            "example.com",
            &[[127, 0, 0, 2], [127, 0, 0, 1], [10, 0, 0, 1]],
            300,
        );
        let (out, applied) = p.apply_a("example.com", msg).await;
        assert_eq!(
            ips(&out),
            [Ipv4Addr::new(127, 0, 0, 1), Ipv4Addr::new(10, 0, 0, 1)]
        );
        assert!(!applied.replaced);
        assert!(p.routes.get("example.com").is_none());
    }

    #[tokio::test]
    async fn all_blocked_is_rerouted_and_routed() {
        let (p, _l) = policy().await;
        let msg = cname_response(
            "www.example.com",
            "cdn.example.net",
            &[[127, 0, 0, 2], [127, 0, 0, 3]],
        );
        let (out, applied) = p.apply_a("www.example.com", msg).await;
        assert_eq!(ips(&out), [REDIRECT]);
        assert!(applied.replaced);
        assert_eq!(
            p.routes.get("www.example.com").unwrap()[..],
            [Ipv4Addr::new(127, 0, 0, 2), Ipv4Addr::new(127, 0, 0, 3)]
        );
    }

    #[tokio::test]
    async fn nothing_is_rerouted_while_the_proxy_is_down() {
        let (p, _l) = policy().await;
        p.proxy.set_healthy(false);
        let msg = a_response("example.com", &[[127, 0, 0, 2]], 300);
        let (out, applied) = p.apply_a("example.com", msg.clone()).await;
        assert_eq!(out, msg);
        assert!(!applied.replaced);
        assert!(p.routes.get("example.com").is_none());
    }

    #[tokio::test]
    async fn derived_answers_follow_the_a_decision() {
        let (p, _l) = policy().await;
        let msg = a_response("example.com", &[[1, 1, 1, 1]], 300);
        let rerouted = Applied {
            replaced: true,
            ttl_cap: Some(60),
        };
        let (out, applied) = p.apply_derived(msg.clone(), rerouted);
        assert_eq!(parse_response(&out).unwrap().records.len(), 1); // only the OPT record
        assert_eq!(applied, rerouted);

        let capped = Applied {
            replaced: false,
            ttl_cap: Some(60),
        };
        assert_eq!(p.apply_derived(msg.clone(), capped), (msg, capped));
    }

    #[tokio::test]
    async fn named_domains_make_any_ip_a_candidate() {
        let cfg = RerouteConfig {
            candidate_ranges: Vec::new(),
            domains: vec!["example.com".into()],
            ..Default::default()
        };
        let (p, _l) = policy_with(cfg, None).await;

        let msg = a_response("www.example.com", &[[127, 0, 0, 2]], 300);
        let (out, applied) = p.apply_a("www.example.com", msg).await;
        assert_eq!(ips(&out), [REDIRECT]);
        assert!(applied.replaced);

        let msg = cname_response("alias.test", "cdn.Example.com", &[[127, 0, 0, 3]]);
        let (out, _) = p.apply_a("alias.test", msg).await;
        assert_eq!(ips(&out), [REDIRECT], "matched through the CNAME target");
        assert!(p.routes.get("alias.test").is_some());

        let msg = a_response("example.org", &[[127, 0, 0, 2]], 300);
        let (out, applied) = p.apply_a("example.org", msg.clone()).await;
        assert_eq!((out, applied), (msg, Applied::default()));
    }

    #[tokio::test]
    async fn named_domains_are_probed_outside_a_block() {
        let server = FeedServer::start("").await;
        let feed = Arc::new(feed_of(&[(server.url(), FeedKind::Ips)], 600));
        feed.refresh().await.unwrap();
        let cfg = RerouteConfig {
            candidate_ranges: vec!["127.0.0.0/8".into()],
            domains: vec!["example.com".into()],
            ..Default::default()
        };
        let (p, _l) = policy_with(cfg, Some(feed)).await;

        let msg = a_response("example.com", &[[127, 0, 0, 2]], 300);
        assert_eq!(ips(&p.apply_a("example.com", msg).await.0), [REDIRECT]);
        let msg = a_response("other.test", &[[127, 0, 0, 4]], 300);
        assert_eq!(
            ips(&p.apply_a("other.test", msg).await.0),
            [Ipv4Addr::new(127, 0, 0, 4)],
            "unnamed candidates still take the shortcut"
        );
    }

    #[tokio::test]
    async fn listed_domains_are_rerouted_without_probing() {
        let server = FeedServer::start("example.com\n").await;
        let feed = Arc::new(feed_of(&[(server.url(), FeedKind::Domains)], 600));
        feed.refresh().await.unwrap();
        let cfg = RerouteConfig {
            candidate_ranges: vec![substituted("127.0.0.0/8", [127, 0, 0, 1])],
            ..Default::default()
        };
        let (p, _l) = policy_with(cfg, Some(feed)).await;

        let msg = a_response("www.example.com", &[[127, 0, 0, 1]], 300);
        let (out, applied) = p.apply_a("www.example.com", msg.clone()).await;
        assert_eq!(ips(&out), [REDIRECT], "reachable, rerouted anyway");
        assert!(applied.replaced);

        p.proxy.set_healthy(false);
        let (out, applied) = p.apply_a("www.example.com", msg.clone()).await;
        assert_eq!(out, msg);
        assert!(!applied.replaced);
    }

    #[tokio::test]
    async fn a_reachable_substitute_replaces_blocked_ips() {
        let cfg = RerouteConfig {
            candidate_ranges: vec![substituted("127.0.0.0/8", [127, 0, 0, 1])],
            ..Default::default()
        };
        let (p, _l) = policy_with(cfg, None).await;
        p.proxy.set_healthy(false);

        let msg = a_response("example.com", &[[127, 0, 0, 2], [127, 0, 0, 3]], 300);
        let (out, applied) = p.apply_a("example.com", msg).await;
        assert_eq!(ips(&out), [Ipv4Addr::LOCALHOST]);
        assert_eq!(
            applied,
            Applied {
                replaced: true,
                ttl_cap: Some(60)
            }
        );
        assert!(p.routes.get("example.com").is_none());
    }

    #[tokio::test]
    async fn a_blocked_substitute_falls_back_to_the_proxy() {
        let cfg = RerouteConfig {
            candidate_ranges: vec![substituted("127.0.0.0/8", [127, 0, 0, 9])],
            ..Default::default()
        };
        let (p, _l) = policy_with(cfg, None).await;
        let msg = a_response("example.com", &[[127, 0, 0, 2]], 300);
        let (out, applied) = p.apply_a("example.com", msg).await;
        assert_eq!(ips(&out), [REDIRECT]);
        assert!(applied.replaced);
        assert!(p.routes.get("example.com").is_some());
    }
}
