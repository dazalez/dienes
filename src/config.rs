use std::net::SocketAddr;
use std::path::Path;

use anyhow::{Context, Result};
use serde::Deserialize;

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Config {
    pub server: ServerConfig,
    pub upstream: UpstreamConfig,
    pub cache: CacheConfig,
}

impl Config {
    pub fn load(path: Option<&Path>) -> Result<Self> {
        let Some(path) = path else {
            return Ok(Self::default());
        };
        let text = std::fs::read_to_string(path)
            .with_context(|| format!("cannot read {}", path.display()))?;
        toml::from_str(&text)
            .with_context(|| format!("invalid configuration in {}", path.display()))
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ServerConfig {
    /// Listen address for UDP and TCP.
    pub listen: SocketAddr,
    /// Tasks reading from the UDP socket in parallel.
    pub udp_workers: usize,
    pub tcp_idle_timeout_ms: u64,
}

impl Default for ServerConfig {
    fn default() -> Self {
        Self {
            listen: "0.0.0.0:53".parse().unwrap(),
            udp_workers: 4,
            tcp_idle_timeout_ms: 10_000,
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct UpstreamConfig {
    /// Maximum time to get a response from any upstream.
    pub timeout_ms: u64,
    /// Maximum time to open the TCP+TLS connection to an upstream.
    pub connect_timeout_ms: u64,
    /// DoH servers raced in parallel; the first valid response wins.
    pub servers: Vec<UpstreamServer>,
}

impl Default for UpstreamConfig {
    fn default() -> Self {
        Self {
            timeout_ms: 2_000,
            connect_timeout_ms: 1_500,
            servers: vec![
                UpstreamServer {
                    url: "https://cloudflare-dns.com/dns-query".into(),
                    bootstrap: vec![
                        "1.1.1.1:443".parse().unwrap(),
                        "1.0.0.1:443".parse().unwrap(),
                    ],
                },
                UpstreamServer {
                    url: "https://dns.quad9.net/dns-query".into(),
                    bootstrap: vec![
                        "9.9.9.9:443".parse().unwrap(),
                        "149.112.112.112:443".parse().unwrap(),
                    ],
                },
            ],
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UpstreamServer {
    /// DoH URL (RFC 8484).
    pub url: String,
    /// Fixed server addresses, so no DNS is needed to reach it.
    pub bootstrap: Vec<SocketAddr>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct CacheConfig {
    pub max_entries: u64,
    /// Minimum and maximum TTL (s) used to cache a positive response.
    pub min_ttl: u32,
    pub max_ttl: u32,
    /// Maximum TTL (s) for negative responses (NXDOMAIN / NODATA).
    pub negative_max_ttl: u32,
    /// TTL (s) for negative responses without a SOA.
    pub negative_default_ttl: u32,
    /// Time (s) an expired response is kept to serve it if the upstream fails (RFC 8767).
    pub stale_window_secs: u64,
    /// TTL (s) used when serving an expired response.
    pub stale_ttl: u32,
    /// Maximum time (ms) to refresh an expired response before serving it as is.
    pub stale_refresh_timeout_ms: u64,
    /// Remaining TTL fraction below which a hit triggers a background refresh.
    pub prefetch_threshold: f64,
    /// Minimum entry TTL (s) for background refresh to apply.
    pub prefetch_min_ttl: u32,
}

impl Default for CacheConfig {
    fn default() -> Self {
        Self {
            max_entries: 50_000,
            min_ttl: 0,
            max_ttl: 86_400,
            negative_max_ttl: 300,
            negative_default_ttl: 60,
            stale_window_secs: 86_400,
            stale_ttl: 30,
            stale_refresh_timeout_ms: 1_500,
            prefetch_threshold: 0.1,
            prefetch_min_ttl: 10,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_include_two_upstreams() {
        let cfg = Config::default();
        assert_eq!(cfg.upstream.servers.len(), 2);
        assert_eq!(cfg.server.listen.port(), 53);
    }

    #[test]
    fn partial_toml_keeps_defaults() {
        let cfg: Config = toml::from_str("[server]\nlisten = \"127.0.0.1:5353\"\n").unwrap();
        assert_eq!(cfg.server.listen.port(), 5353);
        assert_eq!(cfg.server.udp_workers, 4);
        assert_eq!(cfg.cache.stale_ttl, 30);
    }

    #[test]
    fn unknown_fields_are_rejected() {
        assert!(toml::from_str::<Config>("[server]\nlisten_typo = 1\n").is_err());
    }
}
