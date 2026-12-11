//! dienes: a DNS server that routes traffic to ISP-blocked IPs through a proxy.
//! See `docs/architecture.md`.

pub mod admin;
pub mod cache;
pub mod config;
pub mod detector;
pub mod domains;
pub mod feed;
pub mod forwarder;
pub mod metrics;
pub mod policy;
pub mod proxy;
pub mod ranges;
pub mod resolver;
pub mod routes;
pub mod server;
pub mod singleflight;
pub mod sniff;
pub mod upstream;
pub mod wire;

use std::sync::Arc;
use std::time::Duration;

use anyhow::Result;

use crate::admin::Admin;
use crate::config::Config;
use crate::feed::Feed;
use crate::forwarder::Forwarder;
use crate::policy::Policy;
use crate::proxy::Proxy;
use crate::resolver::Resolver;
use crate::routes::RouteTable;
use crate::server::Server;
use crate::upstream::Upstream;

/// Builds every component and binds the sockets, without connecting to upstreams or the
/// proxy yet.
pub async fn bind(cfg: &Config) -> Result<Server> {
    let upstream = Upstream::new(&cfg.upstream)?;
    let (policy, forwarder, feed) = match cfg.reroute.redirect_ip {
        None => (None, None, None),
        Some(redirect_ip) => {
            let proxy = Arc::new(Proxy::from_config(&cfg.forwarder)?);
            let feed = Feed::new(&cfg.reroute)?.map(Arc::new);
            let routes = Arc::new(RouteTable::new(Duration::from_secs(
                cfg.reroute.route_ttl_secs,
            )));
            let policy = Policy::new(
                &cfg.reroute,
                redirect_ip,
                routes.clone(),
                proxy.clone(),
                feed.clone(),
            )?;
            let forwarder = Forwarder::bind(&cfg.forwarder, routes, proxy).await?;
            (Some(policy), Some(forwarder), feed)
        }
    };
    let resolver = Arc::new(Resolver::new(upstream, policy, &cfg.cache));
    let admin = match cfg.metrics.enabled {
        true => Some(Admin::bind(cfg.metrics.listen).await?),
        false => None,
    };
    Server::bind(&cfg.server, resolver, forwarder, feed, admin).await
}
