//! dienes: a DNS server that routes traffic to ISP-blocked IPs through a proxy.
//! See `docs/architecture.md`.

pub mod cache;
pub mod config;
pub mod resolver;
pub mod server;
pub mod singleflight;
pub mod upstream;
pub mod wire;

use std::sync::Arc;

use anyhow::Result;

use crate::config::Config;
use crate::resolver::Resolver;
use crate::server::Server;
use crate::upstream::Upstream;

/// Builds the resolver and binds the sockets, without connecting to the upstreams yet.
pub async fn bind(cfg: &Config) -> Result<Server> {
    let upstream = Upstream::new(&cfg.upstream)?;
    let resolver = Arc::new(Resolver::new(upstream, &cfg.cache));
    Server::bind(&cfg.server, resolver).await
}
