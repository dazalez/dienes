use std::collections::HashSet;
use std::net::Ipv4Addr;
use std::sync::Arc;

use anyhow::Result;
use tracing::debug;

use crate::config::Config;
use crate::detector::{Cause, Detector, Verdict};
use crate::domains::Domains;
use crate::feed::Feed;
use crate::metrics::METRICS;
use crate::proxy::Proxy;
use crate::routes::RouteTable;
use crate::wire::{self, RCODE_NOERROR, ResponseInfo};

/// What the policy did to an answer, and why; it travels with the cache entry.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct Applied {
    /// The A answer was replaced (by the forwarder's address or by substitutes), so the other
    /// address types of the name must not be exposed.
    pub replaced: bool,
    pub ttl_cap: Option<u32>,
    pub decision: Decision,
    /// How the verdicts behind the decision were reached.
    pub cause: Cause,
    /// The name, or a CNAME target, is in `[reroute] domains`.
    pub configured: bool,
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub enum Decision {
    /// No candidate address, or a type the policy does not handle.
    #[default]
    Untouched,
    /// Every candidate was kept (reachable or down), with a capped TTL.
    Kept,
    /// Blocked addresses were removed, the others kept.
    Filtered,
    /// Every address was blocked and was replaced by reachable substitutes.
    Substituted,
    /// Every address was blocked: the name points at the forwarder.
    Rerouted,
    /// It would have been rerouted, but the proxy is unhealthy: real addresses served.
    ProxyDown,
    /// AAAA/HTTPS/SVCB answer emptied because the A answer was replaced.
    Suppressed,
}

impl Decision {
    pub const ALL: [Self; 7] = [
        Self::Untouched,
        Self::Kept,
        Self::Filtered,
        Self::Substituted,
        Self::Rerouted,
        Self::ProxyDown,
        Self::Suppressed,
    ];

    pub fn name(self) -> &'static str {
        match self {
            Self::Untouched => "untouched",
            Self::Kept => "kept",
            Self::Filtered => "filtered",
            Self::Substituted => "substituted",
            Self::Rerouted => "rerouted",
            Self::ProxyDown => "proxy_down",
            Self::Suppressed => "suppressed",
        }
    }
}

pub struct Policy {
    detector: Arc<Detector>,
    domains: Domains,
    always: Domains,
    feed: Option<Arc<Feed>>,
    routes: Arc<RouteTable>,
    proxy: Arc<Proxy>,
    redirect_ip: Ipv4Addr,
    answer_ttl: u32,
}

impl Policy {
    pub fn new(
        cfg: &Config,
        redirect_ip: Ipv4Addr,
        routes: Arc<RouteTable>,
        proxy: Arc<Proxy>,
        feed: Option<Arc<Feed>>,
    ) -> Result<Self> {
        let (domains, always) = domain_sets(cfg)?;
        let detector = Detector::new(
            &cfg.candidates,
            &cfg.probe,
            feed.clone(),
            Some(proxy.clone()),
        )?;
        Ok(Self {
            detector: Arc::new(detector),
            domains,
            always,
            feed,
            routes,
            proxy,
            redirect_ip,
            answer_ttl: cfg.reroute.answer_ttl,
        })
    }

    pub fn detector(&self) -> &Detector {
        &self.detector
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
        let named = names.iter().any(|n| self.domains.matches(n));
        let capped = Applied {
            ttl_cap: Some(self.answer_ttl),
            decision: Decision::Kept,
            configured: named,
            ..Applied::default()
        };

        if names.iter().any(|n| self.always.matches(n)) {
            let capped = Applied {
                cause: Cause::DomainConfig,
                ..capped
            };
            return self.reroute(name, &msg, &info, &ips, capped);
        }

        if let Some(feed) = &self.feed
            && names.iter().any(|n| feed.lists_domain(n))
        {
            let capped = Applied {
                cause: Cause::DomainFeed,
                ..capped
            };
            return self.reroute(name, &msg, &info, &ips, capped);
        }

        let mut candidates: Vec<Ipv4Addr> = ips
            .iter()
            .copied()
            .filter(|&ip| named || self.detector.is_candidate(ip))
            .collect();
        candidates.sort_unstable();
        candidates.dedup();
        if candidates.is_empty() {
            return (
                msg,
                Applied {
                    configured: named,
                    ..Applied::default()
                },
            );
        }

        let verdicts = self.detector.check_all(&candidates).await;
        let blocked: HashSet<Ipv4Addr> = verdicts
            .iter()
            .filter_map(|&(ip, v, _)| (v == Verdict::Blocked).then_some(ip))
            .collect();
        // The cause shown is the one behind the verdicts that decided the answer.
        let decisive =
            |c: &(Ipv4Addr, Verdict, Cause)| blocked.is_empty() || c.1 == Verdict::Blocked;
        let cause = verdicts
            .iter()
            .filter(|c| decisive(c))
            .map(|c| c.2)
            .max()
            .unwrap_or_default();
        let capped = Applied { cause, ..capped };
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
                        decision: Decision::Substituted,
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
                let applied = Applied {
                    decision: Decision::Filtered,
                    ..capped
                };
                (filtered, applied)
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
            let applied = Applied {
                decision: Decision::ProxyDown,
                ..capped
            };
            return (msg.to_vec(), applied);
        }
        self.routes.insert(name, ips);
        METRICS.answer_rerouted();
        debug!(name, "rerouting");
        let resp = wire::a_records_response(msg, info, &[self.redirect_ip], self.answer_ttl);
        (
            resp,
            Applied {
                replaced: true,
                decision: Decision::Rerouted,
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
            .check_all(&substitutes)
            .await
            .into_iter()
            .filter_map(|(ip, v, _)| (v == Verdict::Reachable).then_some(ip))
            .collect();
        (!reachable.is_empty()).then_some(reachable)
    }

    /// Applies the policy to an AAAA, HTTPS or SVCB answer, following the decision taken for the
    /// A answer of the same name: a replaced answer must not leak other addresses or ECH keys.
    pub fn apply_derived(&self, msg: Vec<u8>, a: Applied) -> (Vec<u8>, Applied) {
        match wire::parse_response(&msg) {
            Some(info) if a.replaced => {
                let applied = Applied {
                    decision: Decision::Suppressed,
                    ..a
                };
                (wire::nodata_response(&msg, &info), applied)
            }
            _ => (
                msg,
                Applied {
                    decision: Decision::Untouched,
                    cause: Cause::None,
                    ..a
                },
            ),
        }
    }
}

/// Every configured domain, and those always rerouted.
/// Names configured as candidates, rerouted ones included, and names always rerouted.
fn domain_sets(cfg: &Config) -> Result<(Domains, Domains)> {
    let always: Vec<&str> = cfg.reroute.domains.iter().map(String::as_str).collect();
    let all: Vec<&str> = cfg
        .candidates
        .domains
        .iter()
        .map(String::as_str)
        .chain(always.iter().copied())
        .collect();
    Ok((Domains::parse(&all)?, Domains::parse(&always)?))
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
    use crate::config::{CandidateRange, CandidatesConfig, RerouteConfig, SubstitutedRange};
    use crate::detector::testutil::loopback_detector;
    use crate::feed::FeedKind;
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
            always: Domains::default(),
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
        mut cfg: Config,
        feed: Option<Arc<Feed>>,
    ) -> (Policy, tokio::net::TcpListener) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        cfg.probe.ports = vec![listener.local_addr().unwrap().port()];
        let proxy = Proxy::new(
            "127.0.0.1:1",
            None,
            Duration::from_secs(1),
            "127.0.0.1:1".parse().unwrap(),
        );
        proxy.set_healthy(true);
        let (domains, always) = domain_sets(&cfg).unwrap();
        let policy = Policy {
            // Without a proxy for control probes, unreachable means blocked rather than down.
            detector: Arc::new(
                Detector::new(&cfg.candidates, &cfg.probe, feed.clone(), None).unwrap(),
            ),
            domains,
            always,
            feed,
            routes: Arc::new(RouteTable::new(Duration::from_secs(60))),
            proxy: Arc::new(proxy),
            redirect_ip: REDIRECT,
            answer_ttl: cfg.reroute.answer_ttl,
        };
        (policy, listener)
    }

    fn with_candidates(ranges: Vec<CandidateRange>, domains: &[&str]) -> Config {
        Config {
            candidates: CandidatesConfig {
                ranges,
                domains: domains.iter().map(|&d| d.into()).collect(),
            },
            ..Default::default()
        }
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
        assert_eq!(
            (applied.decision, applied.cause),
            (Decision::Kept, Cause::Probed)
        );
        let (_, again) = p.apply_a("example.com", msg).await;
        assert_eq!(again.cause, Cause::Cached);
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
        assert_eq!(applied.decision, Decision::Filtered);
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
            (applied.decision, applied.cause),
            (Decision::Rerouted, Cause::Probed)
        );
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
        assert_eq!(applied.decision, Decision::ProxyDown);
        assert!(p.routes.get("example.com").is_none());
    }

    #[tokio::test]
    async fn derived_answers_follow_the_a_decision() {
        let (p, _l) = policy().await;
        let msg = a_response("example.com", &[[1, 1, 1, 1]], 300);
        let rerouted = Applied {
            replaced: true,
            ttl_cap: Some(60),
            decision: Decision::Rerouted,
            cause: Cause::IpFeed,
            configured: false,
        };
        let (out, applied) = p.apply_derived(msg.clone(), rerouted);
        assert_eq!(parse_response(&out).unwrap().records.len(), 1); // only the OPT record
        assert_eq!(
            applied,
            Applied {
                decision: Decision::Suppressed,
                ..rerouted
            }
        );

        let capped = Applied {
            ttl_cap: Some(60),
            decision: Decision::Kept,
            cause: Cause::Probed,
            ..Applied::default()
        };
        let (out, applied) = p.apply_derived(msg.clone(), capped);
        assert_eq!(out, msg);
        assert_eq!(applied.ttl_cap, Some(60));
        assert_eq!(
            (applied.decision, applied.cause),
            (Decision::Untouched, Cause::None)
        );
    }

    #[tokio::test]
    async fn named_domains_make_any_ip_a_candidate() {
        let cfg = with_candidates(Vec::new(), &["example.com"]);
        let (p, _l) = policy_with(cfg, None).await;

        let msg = a_response("www.example.com", &[[127, 0, 0, 2]], 300);
        let (out, applied) = p.apply_a("www.example.com", msg).await;
        assert_eq!(ips(&out), [REDIRECT]);
        assert!(applied.replaced && applied.configured);

        let msg = cname_response("alias.test", "cdn.Example.com", &[[127, 0, 0, 3]]);
        let (out, _) = p.apply_a("alias.test", msg).await;
        assert_eq!(ips(&out), [REDIRECT], "matched through the CNAME target");
        assert!(p.routes.get("alias.test").is_some());

        let msg = a_response("example.org", &[[127, 0, 0, 2]], 300);
        let (out, applied) = p.apply_a("example.org", msg.clone()).await;
        assert_eq!((out, applied), (msg, Applied::default()));
    }

    #[tokio::test]
    async fn candidates_are_probed_outside_a_block() {
        let server = FeedServer::start("").await;
        let feed = Arc::new(feed_of(&[(server.url(), FeedKind::Ips)], 600));
        feed.refresh().await.unwrap();
        let cfg = with_candidates(vec!["127.0.0.0/8".into()], &["example.com"]);
        let (p, _l) = policy_with(cfg, Some(feed)).await;

        let msg = a_response("example.com", &[[127, 0, 0, 2]], 300);
        assert_eq!(ips(&p.apply_a("example.com", msg).await.0), [REDIRECT]);
        let msg = a_response("other.test", &[[127, 0, 0, 4]], 300);
        let (out, applied) = p.apply_a("other.test", msg).await;
        assert_eq!(ips(&out), [REDIRECT], "unnamed candidates too");
        assert_eq!(applied.cause, Cause::Probed);
    }

    #[tokio::test]
    async fn listed_domains_are_rerouted_without_probing() {
        let server = FeedServer::start("example.com\n").await;
        let feed = Arc::new(feed_of(&[(server.url(), FeedKind::Domains)], 600));
        feed.refresh().await.unwrap();
        let cfg = with_candidates(vec![substituted("127.0.0.0/8", [127, 0, 0, 1])], &[]);
        let (p, _l) = policy_with(cfg, Some(feed)).await;

        let msg = a_response("www.example.com", &[[127, 0, 0, 1]], 300);
        let (out, applied) = p.apply_a("www.example.com", msg.clone()).await;
        assert_eq!(ips(&out), [REDIRECT], "reachable, rerouted anyway");
        assert!(applied.replaced);
        assert_eq!(applied.cause, Cause::DomainFeed);

        p.proxy.set_healthy(false);
        let (out, applied) = p.apply_a("www.example.com", msg.clone()).await;
        assert_eq!(out, msg);
        assert!(!applied.replaced);
        assert_eq!(applied.decision, Decision::ProxyDown);
    }

    #[tokio::test]
    async fn always_domains_are_rerouted_without_probing() {
        let cfg = Config {
            reroute: RerouteConfig {
                domains: vec!["example.org".into()],
                ..Default::default()
            },
            ..with_candidates(
                vec![substituted("127.0.0.0/8", [127, 0, 0, 1])],
                &["example.com"],
            )
        };
        let (p, _l) = policy_with(cfg, None).await;

        let msg = a_response("www.example.org", &[[127, 0, 0, 1]], 300);
        let (out, applied) = p.apply_a("www.example.org", msg.clone()).await;
        assert_eq!(ips(&out), [REDIRECT], "reachable, rerouted anyway");
        assert!(applied.replaced && applied.configured);
        assert_eq!(applied.cause, Cause::DomainConfig);
        assert!(p.routes.get("www.example.org").is_some());

        let msg = cname_response("alias.test", "cdn.example.org", &[[127, 0, 0, 1]]);
        let (out, _) = p.apply_a("alias.test", msg).await;
        assert_eq!(ips(&out), [REDIRECT], "matched through the CNAME target");

        let msg = a_response("example.com", &[[127, 0, 0, 1]], 300);
        let (out, applied) = p.apply_a("example.com", msg.clone()).await;
        assert_eq!(out, msg, "a plain entry is still probed");
        assert_eq!(applied.cause, Cause::Probed);

        p.proxy.set_healthy(false);
        let msg = a_response("example.org", &[[127, 0, 0, 1]], 300);
        let (out, applied) = p.apply_a("example.org", msg.clone()).await;
        assert_eq!(out, msg);
        assert_eq!(applied.decision, Decision::ProxyDown);
    }

    #[tokio::test]
    async fn a_reachable_substitute_replaces_blocked_ips() {
        let cfg = with_candidates(vec![substituted("127.0.0.0/8", [127, 0, 0, 1])], &[]);
        let (p, _l) = policy_with(cfg, None).await;
        p.proxy.set_healthy(false);

        let msg = a_response("example.com", &[[127, 0, 0, 2], [127, 0, 0, 3]], 300);
        let (out, applied) = p.apply_a("example.com", msg).await;
        assert_eq!(ips(&out), [Ipv4Addr::LOCALHOST]);
        assert!(applied.replaced);
        assert_eq!(applied.ttl_cap, Some(60));
        assert_eq!(applied.decision, Decision::Substituted);
        assert!(p.routes.get("example.com").is_none());
    }

    #[tokio::test]
    async fn a_blocked_substitute_falls_back_to_the_proxy() {
        let cfg = with_candidates(vec![substituted("127.0.0.0/8", [127, 0, 0, 9])], &[]);
        let (p, _l) = policy_with(cfg, None).await;
        let msg = a_response("example.com", &[[127, 0, 0, 2]], 300);
        let (out, applied) = p.apply_a("example.com", msg).await;
        assert_eq!(ips(&out), [REDIRECT]);
        assert!(applied.replaced);
        assert!(p.routes.get("example.com").is_some());
    }
}
