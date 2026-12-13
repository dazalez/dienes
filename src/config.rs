use std::net::{Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{Context, Result};
use serde::{Deserialize, Deserializer, de::Error as _};

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Config {
    pub dns: DnsConfig,
    pub upstream: UpstreamConfig,
    pub cache: CacheConfig,
    pub candidates: CandidatesConfig,
    pub probe: ProbeConfig,
    pub feeds: FeedsConfig,
    pub reroute: RerouteConfig,
    pub forwarder: ForwarderConfig,
    pub proxy: ProxyConfig,
    pub http: HttpConfig,
    pub web: WebConfig,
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
pub struct DnsConfig {
    /// Listen address for UDP and TCP.
    pub listen: SocketAddr,
    /// Tasks reading from the UDP socket in parallel.
    pub udp_workers: usize,
    #[serde(deserialize_with = "duration")]
    pub tcp_idle_timeout: Duration,
}

impl Default for DnsConfig {
    fn default() -> Self {
        Self {
            listen: "0.0.0.0:53".parse().unwrap(),
            udp_workers: 4,
            tcp_idle_timeout: Duration::from_secs(10),
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct UpstreamConfig {
    /// Maximum time to get a response from any upstream.
    #[serde(deserialize_with = "duration")]
    pub timeout: Duration,
    /// Maximum time to open the TCP+TLS connection to an upstream.
    #[serde(deserialize_with = "duration")]
    pub connect_timeout: Duration,
    /// DoH servers raced in parallel; the first valid response wins.
    pub servers: Vec<UpstreamServer>,
}

impl Default for UpstreamConfig {
    fn default() -> Self {
        Self {
            timeout: Duration::from_secs(2),
            connect_timeout: Duration::from_millis(1_500),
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

/// TTLs are in seconds, as on the wire.
#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct CacheConfig {
    pub capacity: u64,
    /// Bounds of the TTL used to cache a positive response.
    #[serde(deserialize_with = "ttl")]
    pub min_ttl: u32,
    #[serde(deserialize_with = "ttl")]
    pub max_ttl: u32,
    pub negative: NegativeCacheConfig,
    pub stale: StaleConfig,
    pub prefetch: PrefetchConfig,
}

impl Default for CacheConfig {
    fn default() -> Self {
        Self {
            capacity: 50_000,
            min_ttl: 0,
            max_ttl: 86_400,
            negative: NegativeCacheConfig::default(),
            stale: StaleConfig::default(),
            prefetch: PrefetchConfig::default(),
        }
    }
}

/// NXDOMAIN and NODATA responses.
#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct NegativeCacheConfig {
    #[serde(deserialize_with = "ttl")]
    pub max_ttl: u32,
    /// TTL of a negative response without a SOA.
    #[serde(deserialize_with = "ttl")]
    pub default_ttl: u32,
}

impl Default for NegativeCacheConfig {
    fn default() -> Self {
        Self {
            max_ttl: 300,
            default_ttl: 60,
        }
    }
}

/// Serving expired responses when the upstream fails (RFC 8767).
#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct StaleConfig {
    /// How long an expired response is kept.
    #[serde(deserialize_with = "duration")]
    pub max_age: Duration,
    /// TTL of an expired response when served.
    #[serde(deserialize_with = "ttl")]
    pub ttl: u32,
    /// Time to refresh an expired response before serving it as is.
    #[serde(deserialize_with = "duration")]
    pub refresh_timeout: Duration,
}

impl Default for StaleConfig {
    fn default() -> Self {
        Self {
            max_age: Duration::from_secs(86_400),
            ttl: 30,
            refresh_timeout: Duration::from_millis(1_500),
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct PrefetchConfig {
    /// Remaining TTL fraction below which a hit triggers a background refresh.
    pub threshold: f64,
    /// Entries with a shorter TTL are not refreshed in the background.
    #[serde(deserialize_with = "ttl")]
    pub min_ttl: u32,
}

impl Default for PrefetchConfig {
    fn default() -> Self {
        Self {
            threshold: 0.1,
            min_ttl: 10,
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct CandidatesConfig {
    /// IPv4 prefixes that may be blocked (CIDR). IPs outside them are never probed, unless
    /// their name is in `domains`.
    pub ranges: Vec<CandidateRange>,
    /// Names whose resolved IPs are all candidates, whatever their range. A name also covers its
    /// subdomains, and it matches the queried name or any CNAME target in the answer.
    pub domains: Vec<String>,
}

impl Default for CandidatesConfig {
    fn default() -> Self {
        Self {
            ranges: CLOUDFLARE_V4.iter().map(|&r| r.into()).collect(),
            domains: Vec::new(),
        }
    }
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

#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ProbeConfig {
    /// Ports probed on a candidate IP: it is reachable when any of them connects.
    pub ports: Vec<u16>,
    /// Time a query waits for a probe; past it the IP is treated as blocked while a background
    /// probe bounded by `timeout` settles the decision.
    #[serde(deserialize_with = "duration")]
    pub budget: Duration,
    #[serde(deserialize_with = "duration")]
    pub timeout: Duration,
    pub max_concurrent: usize,
    /// How long a verdict is reused.
    #[serde(deserialize_with = "duration")]
    pub reachable_lifetime: Duration,
    #[serde(deserialize_with = "duration")]
    pub blocked_lifetime: Duration,
}

impl Default for ProbeConfig {
    fn default() -> Self {
        Self {
            ports: vec![443, 80],
            budget: Duration::from_millis(150),
            timeout: Duration::from_secs(2),
            max_concurrent: 64,
            reachable_lifetime: Duration::from_secs(300),
            blocked_lifetime: Duration::from_secs(300),
        }
    }
}

/// Plain-text lists, fetched over HTTP and combined.
#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct FeedsConfig {
    #[serde(deserialize_with = "duration")]
    pub refresh_interval: Duration,
    #[serde(deserialize_with = "duration")]
    pub timeout: Duration,
    /// A list not refreshed within this time is ignored until it is again.
    #[serde(deserialize_with = "duration")]
    pub max_age: Duration,
    /// URLs of lists of IPs: listed IPs are blocked without probing, and any non-empty list
    /// means a block is active.
    pub blocked_ips: Vec<String>,
    /// URLs of lists of names, always rerouted.
    pub rerouted_domains: Vec<String>,
}

impl Default for FeedsConfig {
    fn default() -> Self {
        Self {
            refresh_interval: Duration::from_secs(60),
            timeout: Duration::from_secs(10),
            max_age: Duration::from_secs(600),
            blocked_ips: Vec::new(),
            rerouted_domains: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct RerouteConfig {
    /// Address answered for rerouted domains, where the forwarder listens. Rerouting is disabled
    /// while unset.
    pub answer_ip: Option<Ipv4Addr>,
    /// TTL (s) of rerouted answers, and cap for any answer holding candidate IPs, so that
    /// decisions are revisited soon after a block starts or ends.
    #[serde(deserialize_with = "ttl")]
    pub answer_ttl: u32,
    /// How long a rerouted domain stays routable after its last rerouted answer.
    #[serde(deserialize_with = "duration")]
    pub route_lifetime: Duration,
    /// Names rerouted without probing: blocks by SNI or `Host` cut the name, not the address,
    /// so a TCP probe finds it reachable. Matched like `[candidates] domains`.
    pub domains: Vec<String>,
}

impl Default for RerouteConfig {
    fn default() -> Self {
        Self {
            answer_ip: None,
            answer_ttl: 60,
            route_lifetime: Duration::from_secs(600),
            domains: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ForwarderConfig {
    pub listen_https: SocketAddr,
    pub listen_http: SocketAddr,
    /// Time a client has to send its TLS ClientHello or HTTP request headers.
    #[serde(deserialize_with = "duration")]
    pub handshake_timeout: Duration,
    pub max_connections: usize,
}

impl Default for ForwarderConfig {
    fn default() -> Self {
        Self {
            listen_https: "0.0.0.0:443".parse().unwrap(),
            listen_http: "0.0.0.0:80".parse().unwrap(),
            handshake_timeout: Duration::from_secs(5),
            max_connections: 4_096,
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ProxyConfig {
    /// HTTP proxy supporting `CONNECT`, as `host:port`. Required when rerouting is enabled.
    /// Credentials, if any, come from `DIENES_PROXY_USERNAME` and `DIENES_PROXY_PASSWORD`.
    pub address: Option<String>,
    /// Time to reach the proxy and get its answer to `CONNECT`.
    #[serde(deserialize_with = "duration")]
    pub connect_timeout: Duration,
    /// Every `health_interval` a `CONNECT` to `health_target` checks the proxy; while it fails,
    /// nothing is rerouted.
    #[serde(deserialize_with = "duration")]
    pub health_interval: Duration,
    pub health_target: SocketAddr,
}

impl Default for ProxyConfig {
    fn default() -> Self {
        Self {
            address: None,
            connect_timeout: Duration::from_secs(5),
            health_interval: Duration::from_secs(30),
            health_target: "1.1.1.1:443".parse().unwrap(),
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct HttpConfig {
    /// Serves `/metrics` (Prometheus), `/healthz`, `/readyz` and, with `[web]`, the web UI.
    pub enabled: bool,
    pub listen: SocketAddr,
}

impl Default for HttpConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            listen: "0.0.0.0:9153".parse().unwrap(),
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct WebConfig {
    /// Serves the web administration UI and its API on `[http] listen`. The login comes from
    /// `DIENES_ADMIN_USERNAME` and `DIENES_ADMIN_PASSWORD`.
    pub enabled: bool,
    #[serde(deserialize_with = "duration")]
    pub session_lifetime: Duration,
    /// Keeps every query (name, client and what was done with it) for the query log and the
    /// top lists. Off by default: DNS queries are private.
    pub query_log: bool,
    /// Queries kept in memory for the query log, when there is no `[storage] path`.
    pub query_log_capacity: usize,
    /// Finished or rejected forwarded connections kept in memory.
    pub connection_log_capacity: usize,
}

impl Default for WebConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            session_lifetime: Duration::from_secs(86_400),
            query_log: false,
            query_log_capacity: 10_000,
            connection_log_capacity: 1_000,
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct StorageConfig {
    /// SQLite file keeping the web UI's history and the probe verdicts across restarts. Without
    /// it everything is kept in memory only.
    pub path: Option<PathBuf>,
    /// How long logged queries and forwarded connections are kept in the file.
    #[serde(deserialize_with = "duration")]
    pub retention: Duration,
}

impl Default for StorageConfig {
    fn default() -> Self {
        Self {
            path: None,
            retention: Duration::from_secs(15 * 86_400),
        }
    }
}

/// A whole number followed by a unit: `ms`, `s`, `m`, `h` or `d`, e.g. `"150ms"` or `"5m"`.
fn parse_duration(text: &str) -> Result<Duration, String> {
    let split = text
        .find(|c: char| !c.is_ascii_digit())
        .unwrap_or(text.len());
    let (number, unit) = text.split_at(split);
    let invalid = || format!("invalid duration {text:?}: expected e.g. \"150ms\", \"2s\", \"5m\"");
    let n: u64 = number.parse().map_err(|_| invalid())?;
    let secs = |factor: u64| n.checked_mul(factor).map(Duration::from_secs);
    match unit {
        "ms" => Some(Duration::from_millis(n)),
        "s" => secs(1),
        "m" => secs(60),
        "h" => secs(3_600),
        "d" => secs(86_400),
        _ => None,
    }
    .ok_or_else(invalid)
}

fn duration<'de, D: Deserializer<'de>>(d: D) -> Result<Duration, D::Error> {
    parse_duration(&String::deserialize(d)?).map_err(D::Error::custom)
}

/// A duration in whole seconds that fits a DNS TTL (RFC 2181 §8).
fn ttl<'de, D: Deserializer<'de>>(d: D) -> Result<u32, D::Error> {
    let text = String::deserialize(d)?;
    let value = parse_duration(&text).map_err(D::Error::custom)?;
    if value.subsec_nanos() != 0 {
        return Err(D::Error::custom(format!(
            "invalid TTL {text:?}: must be whole seconds"
        )));
    }
    u32::try_from(value.as_secs())
        .ok()
        .filter(|&s| s <= i32::MAX as u32)
        .ok_or_else(|| D::Error::custom(format!("invalid TTL {text:?}: too large")))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_include_two_upstreams() {
        let cfg = Config::default();
        assert_eq!(cfg.upstream.servers.len(), 2);
        assert_eq!(cfg.dns.listen.port(), 53);
    }

    #[test]
    fn partial_toml_keeps_defaults() {
        let cfg: Config = toml::from_str("[dns]\nlisten = \"127.0.0.1:5353\"\n").unwrap();
        assert_eq!(cfg.dns.listen.port(), 5353);
        assert_eq!(cfg.dns.udp_workers, 4);
        assert_eq!(cfg.cache.stale.ttl, 30);
        assert!(cfg.reroute.answer_ip.is_none());
    }

    #[test]
    fn durations_take_a_unit() {
        let parse = |s: &str| parse_duration(s);
        assert_eq!(parse("150ms"), Ok(Duration::from_millis(150)));
        assert_eq!(parse("2s"), Ok(Duration::from_secs(2)));
        assert_eq!(parse("5m"), Ok(Duration::from_secs(300)));
        assert_eq!(parse("1h"), Ok(Duration::from_secs(3_600)));
        assert_eq!(parse("15d"), Ok(Duration::from_secs(15 * 86_400)));
        assert_eq!(parse("0s"), Ok(Duration::ZERO));
        for bad in ["", "10", "s", "1.5s", "-1s", "2 s", "2sec", "2S"] {
            assert!(parse(bad).is_err(), "{bad:?}");
        }
        let numeric = "[upstream]\ntimeout = 2000\n";
        assert!(toml::from_str::<Config>(numeric).is_err());
    }

    #[test]
    fn ttls_are_whole_seconds() {
        let cfg: Config = toml::from_str("[cache]\nmax_ttl = \"1d\"\n").unwrap();
        assert_eq!(cfg.cache.max_ttl, 86_400);
        assert!(toml::from_str::<Config>("[cache]\nmax_ttl = \"1500ms\"\n").is_err());
        assert!(toml::from_str::<Config>("[cache]\nmax_ttl = \"100000d\"\n").is_err());
    }

    #[test]
    fn cache_subtables_parse() {
        let cfg: Config = toml::from_str(
            "[cache.negative]\ndefault_ttl = \"30s\"\n\
             [cache.stale]\nrefresh_timeout = \"500ms\"\n\
             [cache.prefetch]\nthreshold = 0.2\n",
        )
        .unwrap();
        assert_eq!(cfg.cache.negative.default_ttl, 30);
        assert_eq!(cfg.cache.negative.max_ttl, 300);
        assert_eq!(cfg.cache.stale.refresh_timeout, Duration::from_millis(500));
        assert_eq!(cfg.cache.prefetch.threshold, 0.2);
    }

    #[test]
    fn rerouting_sections_parse() {
        let cfg: Config = toml::from_str(
            "[candidates]\nranges = [\"198.51.100.0/24\"]\ndomains = [\"example.com\"]\n\
             [reroute]\nanswer_ip = \"192.0.2.53\"\ndomains = [\"example.org\"]\n\
             [proxy]\naddress = \"192.0.2.10:8888\"\n",
        )
        .unwrap();
        assert_eq!(cfg.reroute.answer_ip, Some(Ipv4Addr::new(192, 0, 2, 53)));
        assert_eq!(cfg.reroute.domains, ["example.org"]);
        assert_eq!(cfg.reroute.answer_ttl, 60);
        assert_eq!(cfg.candidates.ranges, ["198.51.100.0/24".into()]);
        assert_eq!(cfg.candidates.domains, ["example.com"]);
        assert_eq!(cfg.probe.ports, [443, 80]);
        assert_eq!(cfg.proxy.address.as_deref(), Some("192.0.2.10:8888"));
    }

    #[test]
    fn candidate_ranges_take_an_optional_substitute() {
        let cfg: Config = toml::from_str(
            "[candidates]\nranges = [\"198.51.100.0/24\", \
             { range = \"203.0.113.0/24\", substitute = \"192.0.2.80\" }]\n",
        )
        .unwrap();
        let ranges = &cfg.candidates.ranges;
        assert_eq!(ranges[0].range(), "198.51.100.0/24");
        assert_eq!(ranges[0].substitute(), None);
        assert_eq!(ranges[1].range(), "203.0.113.0/24");
        assert_eq!(ranges[1].substitute(), Some(Ipv4Addr::new(192, 0, 2, 80)));

        let typo =
            "[candidates]\nranges = [{ range = \"203.0.113.0/24\", subst = \"192.0.2.80\" }]\n";
        assert!(toml::from_str::<Config>(typo).is_err());
    }

    #[test]
    fn feeds_are_lists_of_urls_by_meaning() {
        let cfg: Config = toml::from_str(
            "[feeds]\nblocked_ips = [\"https://feed.example/ips.txt\"]\n\
             rerouted_domains = [\"https://feed.example/domains.txt\"]\n",
        )
        .unwrap();
        assert_eq!(cfg.feeds.blocked_ips, ["https://feed.example/ips.txt"]);
        assert_eq!(
            cfg.feeds.rerouted_domains,
            ["https://feed.example/domains.txt"]
        );
    }

    #[test]
    fn the_former_layout_is_rejected() {
        for old in [
            "[server]\nlisten = \"0.0.0.0:53\"\n",
            "[reroute]\nredirect_ip = \"192.0.2.53\"\n",
            "[metrics]\nenabled = true\n",
            "[admin]\nenabled = true\n",
            "[[reroute.feeds]]\nurl = \"https://feed.example/ips.txt\"\ntype = \"ips\"\n",
        ] {
            assert!(toml::from_str::<Config>(old).is_err(), "{old}");
        }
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
        assert!(cfg.reroute.answer_ip.is_some() && cfg.proxy.address.is_some());
    }

    #[test]
    fn storage_is_off_unless_a_path_is_given() {
        assert!(Config::default().storage.path.is_none());
        let cfg: Config = toml::from_str("[storage]\npath = \"/data/dienes.sqlite\"\n").unwrap();
        assert_eq!(cfg.storage.path, Some(PathBuf::from("/data/dienes.sqlite")));
        assert_eq!(cfg.storage.retention, Duration::from_secs(15 * 86_400));
    }

    #[test]
    fn unknown_fields_are_rejected() {
        assert!(toml::from_str::<Config>("[dns]\nlisten_typo = 1\n").is_err());
        assert!(toml::from_str::<Config>("[cache.stale]\nwindow = \"1d\"\n").is_err());
    }
}
