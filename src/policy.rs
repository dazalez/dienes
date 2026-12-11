use std::collections::HashSet;
use std::net::Ipv4Addr;
use std::sync::Arc;

use anyhow::Result;
use tracing::debug;

use crate::config::RerouteConfig;
use crate::detector::{Detector, Verdict};
use crate::feed::Feed;
use crate::metrics::METRICS;
use crate::proxy::Proxy;
use crate::routes::RouteTable;
use crate::wire::{self, RCODE_NOERROR};

/// What the policy did to an answer; it travels with the cache entry.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct Applied {
    pub rerouted: bool,
    pub ttl_cap: Option<u32>,
}

pub struct Policy {
    detector: Arc<Detector>,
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
            detector: Arc::new(Detector::new(cfg, feed, Some(proxy.clone()))?),
            routes,
            proxy,
            redirect_ip,
            answer_ttl: cfg.answer_ttl,
        })
    }

    pub async fn apply_a(&self, name: &str, msg: Vec<u8>) -> (Vec<u8>, Applied) {
        let Some(info) = wire::parse_response(&msg).filter(|i| i.rcode == RCODE_NOERROR) else {
            return (msg, Applied::default());
        };
        let ips = wire::a_addresses(&msg, &info);
        let mut candidates: Vec<Ipv4Addr> = ips
            .iter()
            .copied()
            .filter(|&ip| self.detector.is_candidate(ip))
            .collect();
        candidates.sort_unstable();
        candidates.dedup();
        if candidates.is_empty() {
            return (msg, Applied::default());
        }

        let blocked: HashSet<Ipv4Addr> = self
            .detector
            .check_all(&candidates)
            .await
            .into_iter()
            .filter_map(|(ip, v)| (v == Verdict::Blocked).then_some(ip))
            .collect();
        let capped = Applied {
            rerouted: false,
            ttl_cap: Some(self.answer_ttl),
        };
        if blocked.is_empty() {
            return (msg, capped);
        }
        let all_blocked = ips.iter().all(|ip| blocked.contains(ip));
        if all_blocked && !self.proxy.is_healthy() {
            return (msg, capped);
        }

        if all_blocked {
            self.routes.insert(name, &ips);
            METRICS.answer_rerouted();
            debug!(name, "rerouting");
            let redirect = wire::redirect_response(&msg, &info, self.redirect_ip, self.answer_ttl);
            return (
                redirect,
                Applied {
                    rerouted: true,
                    ..capped
                },
            );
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

    /// Applies the policy to an AAAA, HTTPS or SVCB answer, following the decision taken for the
    /// A answer of the same name: a rerouted name must not expose other addresses or ECH keys.
    pub fn apply_derived(&self, msg: Vec<u8>, a: Applied) -> (Vec<u8>, Applied) {
        match wire::parse_response(&msg) {
            Some(info) if a.rerouted => (wire::nodata_response(&msg, &info), a),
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
    use crate::detector::testutil::loopback_detector;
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
            routes: Arc::new(RouteTable::new(Duration::from_secs(60))),
            proxy: Arc::new(proxy),
            redirect_ip: REDIRECT,
            answer_ttl: 60,
        };
        (policy, listener)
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
        assert!(!applied.rerouted);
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
        assert!(!applied.rerouted);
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
        assert!(applied.rerouted);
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
        assert!(!applied.rerouted);
        assert!(p.routes.get("example.com").is_none());
    }

    #[tokio::test]
    async fn derived_answers_follow_the_a_decision() {
        let (p, _l) = policy().await;
        let msg = a_response("example.com", &[[1, 1, 1, 1]], 300);
        let rerouted = Applied {
            rerouted: true,
            ttl_cap: Some(60),
        };
        let (out, applied) = p.apply_derived(msg.clone(), rerouted);
        assert_eq!(parse_response(&out).unwrap().records.len(), 1); // only the OPT record
        assert_eq!(applied, rerouted);

        let capped = Applied {
            rerouted: false,
            ttl_cap: Some(60),
        };
        assert_eq!(p.apply_derived(msg.clone(), capped), (msg, capped));
    }
}
