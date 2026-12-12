use std::net::{Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use serde::Deserialize;

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Config {
    pub server: ServerConfig,
    pub upstream: UpstreamConfig,
    pub cache: CacheConfig,
    pub reroute: RerouteConfig,
    pub forwarder: ForwarderConfig,
    pub metrics: MetricsConfig,
    pub admin: AdminConfig,
    pub storage: StorageConfig,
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
                    url: "https://dns.cloudflare.com/dns-query".into(),
                    bootstrap: vec![
                        "1.1.1.1:443".parse().unwrap(),
                        "1.0.0.1:443".parse().unwrap(),
                    ],
                },
                UpstreamServer {
                    url: "https://dns10.quad9.net/dns-query".into(),
                    bootstrap: vec![
                        "9.9.9.10:443".parse().unwrap(),
                        "149.112.112.10:443".parse().unwrap(),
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

#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct RerouteConfig {
    /// Address answered for rerouted domains, where the forwarder listens. Rerouting is disabled
    /// while unset.
    pub redirect_ip: Option<Ipv4Addr>,
    /// TTL (s) of rerouted answers, and cap for any answer holding candidate IPs, so that
    /// decisions are revisited soon after a block starts or ends.
    pub answer_ttl: u32,
    /// Time (s) a rerouted domain stays routable after its last rerouted answer.
    pub route_ttl_secs: u64,
    /// IPv4 prefixes that may be blocked (CIDR). IPs outside them are never probed, unless
    /// their name is in `domains`.
    pub candidate_ranges: Vec<CandidateRange>,
    /// Names whose resolved IPs are all candidates, whatever their range, or that are always
    /// rerouted. A name also covers its subdomains, and it matches the queried name or any CNAME
    /// target in the answer.
    pub domains: Vec<DomainEntry>,
    /// Plain-text lists of currently blocked IPs or domains, combined.
    pub feeds: Vec<FeedSource>,
    pub feed_refresh_secs: u64,
    pub feed_timeout_ms: u64,
    /// Past this age (s) without a successful refresh a list is ignored, as if unset.
    pub feed_max_age_secs: u64,
    /// Ports probed on a candidate IP: it is reachable when any of them connects. Also read from
    /// the former `probe_port`.
    #[serde(alias = "probe_port", deserialize_with = "one_or_many")]
    pub probe_ports: Vec<u16>,
    /// Time (ms) a query waits for a probe; past it the IP is treated as blocked while a
    /// background probe with `probe_timeout_ms` settles the decision.
    pub probe_budget_ms: u64,
    pub probe_timeout_ms: u64,
    /// How long (s) a probe verdict is reused.
    pub reachable_ttl_secs: u64,
    pub blocked_ttl_secs: u64,
    pub max_concurrent_probes: usize,
}

/// A candidate prefix, optionally with an address that serves the same sites. When every IP of
/// an answer is blocked, a reachable substitute is answered instead of rerouting through the
/// proxy: anycast CDNs serve any of their sites on any of their addresses.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(untagged)]
pub enum CandidateRange {
    Plain(String),
    Substituted(SubstitutedRange),
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SubstitutedRange {
    pub range: String,
    pub substitute: Ipv4Addr,
}

impl CandidateRange {
    pub fn range(&self) -> &str {
        match self {
            Self::Plain(range) | Self::Substituted(SubstitutedRange { range, .. }) => range,
        }
    }

    pub fn substitute(&self) -> Option<Ipv4Addr> {
        match self {
            Self::Plain(_) => None,
            Self::Substituted(s) => Some(s.substitute),
        }
    }
}

impl From<&str> for CandidateRange {
    fn from(range: &str) -> Self {
        Self::Plain(range.into())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(untagged)]
pub enum DomainEntry {
    Plain(String),
    Detailed(DetailedDomain),
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DetailedDomain {
    pub domain: String,
    /// Rerouted through the proxy without probing: blocks by SNI or `Host` cut the name, not
    /// the address, so a TCP probe finds it reachable.
    #[serde(default)]
    pub always: bool,
}

impl DomainEntry {
    pub fn domain(&self) -> &str {
        match self {
            Self::Plain(domain) | Self::Detailed(DetailedDomain { domain, .. }) => domain,
        }
    }

    pub fn always(&self) -> bool {
        matches!(self, Self::Detailed(DetailedDomain { always: true, .. }))
    }
}

impl From<&str> for DomainEntry {
    fn from(domain: &str) -> Self {
        Self::Plain(domain.into())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FeedSource {
    pub url: String,
    #[serde(rename = "type")]
    pub kind: FeedKind,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum FeedKind {
    /// IPs listed are blocked without probing, and any non-empty list means a block is active.
    Ips,
    /// Names listed (and their subdomains) are always rerouted through the proxy.
    Domains,
}

/// Cloudflare's published IPv4 ranges (https://www.cloudflare.com/ips-v4/).
const CLOUDFLARE_V4: &[&str] = &[
    "173.245.48.0/20",
    "103.21.244.0/22",
    "103.22.200.0/22",
    "103.31.4.0/22",
    "141.101.64.0/18",
    "108.162.192.0/18",
    "190.93.240.0/20",
    "188.114.96.0/20",
    "197.234.240.0/22",
    "198.41.128.0/17",
    "162.158.0.0/15",
    "104.16.0.0/13",
    "104.24.0.0/14",
    "172.64.0.0/13",
    "131.0.72.0/22",
];

impl Default for RerouteConfig {
    fn default() -> Self {
        Self {
            redirect_ip: None,
            answer_ttl: 60,
            route_ttl_secs: 600,
            candidate_ranges: CLOUDFLARE_V4.iter().map(|&r| r.into()).collect(),
            domains: Vec::new(),
            feeds: Vec::new(),
            feed_refresh_secs: 60,
            feed_timeout_ms: 10_000,
            feed_max_age_secs: 600,
            probe_ports: vec![443, 80],
            probe_budget_ms: 150,
            probe_timeout_ms: 2_000,
            reachable_ttl_secs: 300,
            blocked_ttl_secs: 300,
            max_concurrent_probes: 64,
        }
    }
}

fn one_or_many<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Vec<u16>, D::Error> {
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum OneOrMany {
        One(u16),
        Many(Vec<u16>),
    }
    Ok(match OneOrMany::deserialize(d)? {
        OneOrMany::One(port) => vec![port],
        OneOrMany::Many(ports) => ports,
    })
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ForwarderConfig {
    /// HTTP proxy supporting `CONNECT`, as `host:port`. Required when rerouting is enabled.
    /// Credentials, if any, come from `DIENES_PROXY_USERNAME` and `DIENES_PROXY_PASSWORD`.
    pub proxy: Option<String>,
    pub https_listen: SocketAddr,
    pub http_listen: SocketAddr,
    /// Time (ms) a client has to send its TLS ClientHello or HTTP request headers.
    pub handshake_timeout_ms: u64,
    /// Time (ms) to reach the proxy and get its answer to `CONNECT`.
    pub connect_timeout_ms: u64,
    pub max_connections: usize,
    /// Every `health_interval_secs` a `CONNECT` to `health_target` checks the proxy; while it
    /// fails, nothing is rerouted.
    pub health_interval_secs: u64,
    pub health_target: SocketAddr,
}

impl Default for ForwarderConfig {
    fn default() -> Self {
        Self {
            proxy: None,
            https_listen: "0.0.0.0:443".parse().unwrap(),
            http_listen: "0.0.0.0:80".parse().unwrap(),
            handshake_timeout_ms: 5_000,
            connect_timeout_ms: 5_000,
            max_connections: 4_096,
            health_interval_secs: 30,
            health_target: "1.1.1.1:443".parse().unwrap(),
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct MetricsConfig {
    /// Serves `/metrics` (Prometheus), `/healthz` and `/readyz` on `listen`.
    pub enabled: bool,
    pub listen: SocketAddr,
}

impl Default for MetricsConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            listen: "0.0.0.0:9153".parse().unwrap(),
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct AdminConfig {
    /// Serves the web administration UI and its API on `[metrics] listen`. The login comes from
    /// `DIENES_ADMIN_USERNAME` and `DIENES_ADMIN_PASSWORD`.
    pub enabled: bool,
    /// Keeps every query (name, client and what was done with it) for the query log and the
    /// top lists. Off by default: DNS queries are private.
    pub query_log: bool,
    /// Queries kept in memory for the query log, when there is no `[storage] path`.
    pub query_log_size: usize,
    /// Finished or rejected forwarded connections kept in memory.
    pub connection_log_size: usize,
    /// Time (s) a login lasts.
    pub session_ttl_secs: u64,
}

impl Default for AdminConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            query_log: false,
            query_log_size: 10_000,
            connection_log_size: 1_000,
            session_ttl_secs: 86_400,
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct StorageConfig {
    /// SQLite file keeping the admin UI's history and the probe verdicts across restarts. Without
    /// it everything is kept in memory only.
    pub path: Option<PathBuf>,
    /// Days of logged queries and forwarded connections kept in the file.
    pub retention_days: u64,
}

impl Default for StorageConfig {
    fn default() -> Self {
        Self {
            path: None,
            retention_days: 15,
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
        assert!(cfg.reroute.redirect_ip.is_none());
    }

    #[test]
    fn reroute_section_parses() {
        let cfg: Config = toml::from_str(
            "[reroute]\nredirect_ip = \"192.0.2.53\"\ncandidate_ranges = [\"198.51.100.0/24\"]\n",
        )
        .unwrap();
        assert_eq!(cfg.reroute.redirect_ip, Some(Ipv4Addr::new(192, 0, 2, 53)));
        assert_eq!(cfg.reroute.candidate_ranges, ["198.51.100.0/24".into()]);
        assert_eq!(cfg.reroute.answer_ttl, 60);
        assert_eq!(cfg.reroute.probe_ports, [443, 80]);
    }

    #[test]
    fn probe_ports_accept_the_former_single_port() {
        let parse = |toml: &str| toml::from_str::<Config>(toml).unwrap().reroute.probe_ports;
        assert_eq!(
            parse("[reroute]\nprobe_ports = [8443, 8080]\n"),
            [8443, 8080]
        );
        assert_eq!(parse("[reroute]\nprobe_port = 8443\n"), [8443]);
    }

    #[test]
    fn candidate_ranges_take_an_optional_substitute() {
        let cfg: Config = toml::from_str(
            "[reroute]\ncandidate_ranges = [\"198.51.100.0/24\", \
             { range = \"203.0.113.0/24\", substitute = \"192.0.2.80\" }]\n",
        )
        .unwrap();
        let ranges = &cfg.reroute.candidate_ranges;
        assert_eq!(ranges[0].range(), "198.51.100.0/24");
        assert_eq!(ranges[0].substitute(), None);
        assert_eq!(ranges[1].range(), "203.0.113.0/24");
        assert_eq!(ranges[1].substitute(), Some(Ipv4Addr::new(192, 0, 2, 80)));

        let typo = "[reroute]\ncandidate_ranges = [{ range = \"203.0.113.0/24\", subst = \"192.0.2.80\" }]\n";
        assert!(toml::from_str::<Config>(typo).is_err());
    }

    #[test]
    fn domains_may_be_always_rerouted() {
        let cfg: Config = toml::from_str(
            "[reroute]\ndomains = [\"example.com\", { domain = \"example.org\", always = true }, \
             { domain = \"example.net\" }]\n",
        )
        .unwrap();
        let entries: Vec<_> = cfg
            .reroute
            .domains
            .iter()
            .map(|d| (d.domain(), d.always()))
            .collect();
        assert_eq!(
            entries,
            [
                ("example.com", false),
                ("example.org", true),
                ("example.net", false)
            ]
        );

        let typo = "[reroute]\ndomains = [{ domain = \"example.org\", allways = true }]\n";
        assert!(toml::from_str::<Config>(typo).is_err());
    }

    #[test]
    fn feeds_declare_their_type() {
        let cfg: Config = toml::from_str(
            "[reroute]\ndomains = [\"example.com\"]\n\
             [[reroute.feeds]]\nurl = \"https://feed.example/ips.txt\"\ntype = \"ips\"\n\
             [[reroute.feeds]]\nurl = \"https://feed.example/domains.txt\"\ntype = \"domains\"\n",
        )
        .unwrap();
        assert_eq!(cfg.reroute.domains, [DomainEntry::from("example.com")]);
        let kinds: Vec<_> = cfg.reroute.feeds.iter().map(|f| f.kind).collect();
        assert_eq!(kinds, [FeedKind::Ips, FeedKind::Domains]);

        let untyped = "[[reroute.feeds]]\nurl = \"https://feed.example/ips.txt\"\n";
        assert!(toml::from_str::<Config>(untyped).is_err());
    }

    #[test]
    fn the_old_feed_section_is_rejected() {
        assert!(toml::from_str::<Config>("[feed]\nurls = []\n").is_err());
    }

    #[test]
    fn example_file_matches_the_defaults() {
        let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("config.example.toml");
        let example = Config::load(Some(&path)).unwrap();
        let defaults = Config::default();
        assert_eq!(format!("{example:?}"), format!("{defaults:?}"));
    }

    #[test]
    fn deployment_example_is_valid() {
        let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("deploy/config.toml");
        let cfg = Config::load(Some(&path)).unwrap();
        assert!(cfg.reroute.redirect_ip.is_some() && cfg.forwarder.proxy.is_some());
    }

    #[test]
    fn storage_is_off_unless_a_path_is_given() {
        assert!(Config::default().storage.path.is_none());
        let cfg: Config = toml::from_str("[storage]\npath = \"/data/dienes.sqlite\"\n").unwrap();
        assert_eq!(cfg.storage.path, Some(PathBuf::from("/data/dienes.sqlite")));
        assert_eq!(cfg.storage.retention_days, 15);
    }

    #[test]
    fn unknown_fields_are_rejected() {
        assert!(toml::from_str::<Config>("[server]\nlisten_typo = 1\n").is_err());
    }
}
