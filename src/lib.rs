//! dienes: a DNS server that routes traffic to ISP-blocked IPs through a proxy.
//! See `docs/architecture.md`.

pub mod admin;
pub mod cache;
pub mod config;
pub mod detector;
pub mod domains;
pub mod events;
pub mod feed;
pub mod forwarder;
pub mod metrics;
pub mod policy;
pub mod proxy;
pub mod ranges;
pub mod reload;
pub mod resolver;
pub mod routes;
pub mod server;
pub mod singleflight;
pub mod sniff;
pub mod stats;
pub mod store;
pub mod upstream;
pub mod web;
pub mod wire;

use std::sync::Arc;
use std::time::Duration;

use anyhow::{Result, bail};

use crate::admin::Admin;
use crate::config::Config;
use crate::events::Recorder;
use crate::feed::Feed;
use crate::forwarder::Forwarder;
use crate::policy::Policy;
use crate::proxy::Proxy;
use crate::reload::ConfigFile;
use crate::resolver::Resolver;
use crate::routes::RouteTable;
use crate::server::Server;
use crate::stats::Stats;
use crate::store::Store;
use crate::upstream::Upstream;
use crate::web::{Credentials, Sessions, Sources, Web};

/// Query events waiting for the admin UI; past this they are dropped, never waited for.
const EVENT_QUEUE: usize = 8_192;

/// What outlives a configuration reload.
#[derive(Default)]
pub struct Lasting {
    pub config_file: Option<Arc<ConfigFile>>,
    pub sessions: Arc<Sessions>,
}

/// Builds every component and binds the sockets, without connecting to upstreams or the
/// proxy yet.
pub async fn bind(cfg: &Config) -> Result<Server> {
    bind_with(cfg, &Lasting::default()).await
}

pub async fn bind_with(cfg: &Config, lasting: &Lasting) -> Result<Server> {
    let upstream = Upstream::new(&cfg.upstream)?;
    let admin_ui = match cfg.admin.enabled {
        true if !cfg.metrics.enabled => bail!("[admin] enabled needs [metrics] enabled"),
        true => Some(Credentials::from_env()?),
        false => None,
    };
    let store = match &cfg.storage.path {
        Some(path) => Some(Store::open(path, cfg.storage.retention_days)?),
        None => None,
    };
    let stats = match &admin_ui {
        Some(_) => {
            let log_size = if cfg.admin.query_log {
                cfg.admin.query_log_size
            } else {
                0
            };
            let stats = Stats::new(upstream.names(), log_size, cfg.admin.connection_log_size);
            Some(Arc::new(match &store {
                Some(store) => stats.with_store(store.clone())?,
                None => stats,
            }))
        }
        None => None,
    };
    let (recorder, events) = match &stats {
        Some(s) if s.query_log_enabled() => {
            let (recorder, rx) = Recorder::channel(EVENT_QUEUE);
            (Some(recorder), Some(rx))
        }
        _ => (None, None),
    };

    let (policy, forwarder, feed, routes, proxy) = match cfg.reroute.redirect_ip {
        None => (None, None, None, None, None),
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
            if let Some(store) = &store {
                policy.detector().persist_to(store.clone())?;
            }
            let mut forwarder =
                Forwarder::bind(&cfg.forwarder, routes.clone(), proxy.clone()).await?;
            if let Some(stats) = &stats {
                forwarder = forwarder.with_stats(stats.clone());
            }
            (
                Some(policy),
                Some(forwarder),
                feed,
                Some(routes),
                Some(proxy),
            )
        }
    };
    let mut resolver = Resolver::new(upstream, policy, &cfg.cache);
    if let Some(recorder) = recorder {
        resolver = resolver.with_recorder(recorder);
    }
    let resolver = Arc::new(resolver);
    let admin = match cfg.metrics.enabled {
        true => Some(Admin::bind(cfg.metrics.listen).await?),
        false => None,
    };
    let admin = match (admin, admin_ui, stats) {
        (Some(admin), Some(credentials), Some(stats)) => {
            let sources = Sources {
                resolver: resolver.clone(),
                routes,
                proxy,
                feed: feed.clone(),
                config_file: lasting.config_file.clone(),
            };
            let web = Web::new(
                &cfg.admin,
                credentials,
                stats,
                events,
                sources,
                lasting.sessions.clone(),
            );
            Some(admin.with_web(web))
        }
        (admin, ..) => admin,
    };
    Server::bind(&cfg.server, resolver, forwarder, feed, admin).await
}
