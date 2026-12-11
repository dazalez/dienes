use std::net::Ipv4Addr;
use std::sync::atomic::{AtomicU8, AtomicU64, Ordering};
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, anyhow, bail};
use reqwest::header::{ETAG, IF_MODIFIED_SINCE, IF_NONE_MATCH, LAST_MODIFIED};
use reqwest::{Client, StatusCode, Url};
use tokio::task::JoinSet;
use tracing::{info, warn};

use crate::config::{FeedKind, RerouteConfig};
use crate::domains::Domains;
use crate::metrics::METRICS;
use crate::ranges::Ranges;

const MAX_BODY: usize = 16 * 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FeedStatus {
    /// No IP list fetched within `max_age`: the IP feeds are ignored.
    Unknown,
    Inactive,
    Active,
}

/// Every configured list, combined. An IP or a domain is listed if any up-to-date list of its
/// type holds it, and a block is active if any up-to-date IP list is not empty. Domain lists do
/// not signal blocks: they are usually permanent. Out-of-date lists are ignored.
pub struct Feed {
    client: Client,
    sources: Vec<Arc<Source>>,
    refresh: Duration,
    max_age: Duration,
    epoch: AtomicU64,
    domains_epoch: AtomicU64,
    logged: AtomicU8,
}

struct Source {
    url: Url,
    kind: FeedKind,
    state: RwLock<Snapshot>,
}

#[derive(Default)]
struct Snapshot {
    ips: Arc<Ranges>,
    domains: Arc<Domains>,
    fetched_at: Option<Instant>,
    etag: Option<String>,
    last_modified: Option<String>,
    /// Why the last refresh failed, if it did.
    error: Option<String>,
}

/// State of one list, for the admin UI.
#[derive(Debug, Clone)]
pub struct ListState {
    pub url: String,
    pub kind: FeedKind,
    pub fresh: bool,
    pub age: Option<Duration>,
    /// Merged ranges of an IP list, or names of a domain list.
    pub entries: usize,
    pub error: Option<String>,
}

impl Snapshot {
    fn is_fresh(&self, max_age: Duration) -> bool {
        self.fetched_at.is_some_and(|at| at.elapsed() <= max_age)
    }
}

impl Feed {
    /// `None` when no feed is configured.
    pub fn new(cfg: &RerouteConfig) -> Result<Option<Self>> {
        if cfg.feeds.is_empty() {
            return Ok(None);
        }
        let sources = cfg
            .feeds
            .iter()
            .map(|feed| {
                let url = Url::parse(&feed.url)
                    .with_context(|| format!("invalid feed URL: {}", feed.url))?;
                Ok(Arc::new(Source {
                    url,
                    kind: feed.kind,
                    state: RwLock::default(),
                }))
            })
            .collect::<Result<_>>()?;
        let client = Client::builder()
            .timeout(Duration::from_millis(cfg.feed_timeout_ms))
            .user_agent(concat!("dienes/", env!("CARGO_PKG_VERSION")))
            .build()
            .context("cannot build the feed client")?;
        Ok(Some(Self {
            client,
            sources,
            refresh: Duration::from_secs(cfg.feed_refresh_secs.max(1)),
            max_age: Duration::from_secs(cfg.feed_max_age_secs),
            epoch: AtomicU64::new(0),
            domains_epoch: AtomicU64::new(0),
            logged: AtomicU8::new(u8::MAX),
        }))
    }

    pub fn status(&self) -> FeedStatus {
        self.fresh(FeedKind::Ips)
            .map(|state| {
                if state.ips.is_empty() {
                    FeedStatus::Inactive
                } else {
                    FeedStatus::Active
                }
            })
            .max_by_key(|status| *status as u8)
            .unwrap_or(FeedStatus::Unknown)
    }

    pub fn lists(&self, ip: Ipv4Addr) -> bool {
        self.fresh(FeedKind::Ips)
            .any(|state| state.ips.contains(ip))
    }

    /// `name` must be lowercase, without the trailing dot.
    pub fn lists_domain(&self, name: &str) -> bool {
        self.fresh(FeedKind::Domains)
            .any(|state| state.domains.matches(name))
    }

    fn fresh(&self, kind: FeedKind) -> impl Iterator<Item = ListView> + '_ {
        self.sources
            .iter()
            .filter(move |source| source.kind == kind)
            .filter_map(|source| {
                let state = source.state.read().unwrap();
                state.is_fresh(self.max_age).then(|| ListView {
                    ips: state.ips.clone(),
                    domains: state.domains.clone(),
                })
            })
    }

    pub fn lists_state(&self) -> Vec<ListState> {
        self.sources
            .iter()
            .map(|source| {
                let state = source.state.read().unwrap();
                ListState {
                    url: source.url.to_string(),
                    kind: source.kind,
                    fresh: state.is_fresh(self.max_age),
                    age: state.fetched_at.map(|at| at.elapsed()),
                    entries: match source.kind {
                        FeedKind::Ips => state.ips.len(),
                        FeedKind::Domains => state.domains.len(),
                    },
                    error: state.error.clone(),
                }
            })
            .collect()
    }

    fn has(&self, kind: FeedKind) -> bool {
        self.sources.iter().any(|source| source.kind == kind)
    }

    /// Changes whenever a block starts or ends, so verdicts taken under the previous state can
    /// be discarded.
    pub fn epoch(&self) -> u64 {
        self.epoch.load(Ordering::Relaxed)
    }

    /// Changes whenever a domain list may hold names it did not hold before, so answers decided
    /// under the previous lists can be decided again.
    pub fn domains_epoch(&self) -> u64 {
        self.domains_epoch.load(Ordering::Relaxed)
    }

    /// Refreshes every list in parallel. A failed list keeps its last content until it ages out.
    pub async fn refresh(&self) -> Result<()> {
        let was_active = self.status() == FeedStatus::Active;
        let mut set = JoinSet::new();
        for source in &self.sources {
            let (source, client, max_age) = (source.clone(), self.client.clone(), self.max_age);
            set.spawn(async move {
                let result = source.refresh(&client, max_age).await;
                source.state.write().unwrap().error = result.as_ref().err().map(|e| e.to_string());
                result.map_err(|e| anyhow!("{}: {e}", source.url))
            });
        }
        let mut errors = Vec::new();
        let mut domains_grew = false;
        for result in set.join_all().await {
            match result {
                Ok(grew) => domains_grew |= grew,
                Err(e) => errors.push(e.to_string()),
            }
        }

        if was_active != (self.status() == FeedStatus::Active) {
            self.epoch.fetch_add(1, Ordering::Relaxed);
        }
        if domains_grew {
            self.domains_epoch.fetch_add(1, Ordering::Relaxed);
        }
        if errors.is_empty() {
            Ok(())
        } else {
            Err(anyhow!(errors.join("; ")))
        }
    }

    /// Refreshes the lists forever, logging only when the status changes.
    pub async fn watch(&self) {
        loop {
            self.refresh_logged().await;
            tokio::time::sleep(self.refresh).await;
        }
    }

    pub async fn refresh_logged(&self) {
        if let Err(e) = self.refresh().await {
            warn!(error = %e, "block feed refresh failed");
        }
        if !self.has(FeedKind::Ips) {
            return;
        }
        let status = self.status();
        METRICS.set_feed_status(status as u64);
        if self.logged.swap(status as u8, Ordering::Relaxed) != status as u8 {
            match status {
                FeedStatus::Active => info!("block feed: block active"),
                FeedStatus::Inactive => info!("block feed: no active block"),
                FeedStatus::Unknown => warn!("block feed unavailable: probing every candidate"),
            }
        }
    }
}

struct ListView {
    ips: Arc<Ranges>,
    domains: Arc<Domains>,
}

impl Source {
    /// Returns whether a domain list may now hold names it did not: its content changed, or it
    /// was out of date and counts again.
    async fn refresh(&self, client: &Client, max_age: Duration) -> Result<bool> {
        let mut request = client.get(self.url.clone());
        let was_fresh = {
            let state = self.state.read().unwrap();
            if let Some(etag) = &state.etag {
                request = request.header(IF_NONE_MATCH, etag);
            }
            if let Some(modified) = &state.last_modified {
                request = request.header(IF_MODIFIED_SINCE, modified);
            }
            state.is_fresh(max_age)
        };
        let is_domains = self.kind == FeedKind::Domains;
        let response = request.send().await?;
        if response.status() == StatusCode::NOT_MODIFIED {
            self.state.write().unwrap().fetched_at = Some(Instant::now());
            return Ok(is_domains && !was_fresh);
        }

        let response = response.error_for_status()?;
        let header = |name| {
            response
                .headers()
                .get(name)
                .and_then(|v| v.to_str().ok())
                .map(str::to_owned)
        };
        let (etag, last_modified) = (header(ETAG), header(LAST_MODIFIED));
        let body = response.bytes().await?;
        if body.len() > MAX_BODY {
            bail!("larger than {MAX_BODY} bytes");
        }
        let text = String::from_utf8_lossy(&body);
        let mut state = self.state.write().unwrap();
        let grew = match self.kind {
            FeedKind::Ips => {
                let (list, invalid) = Ranges::from_lines(&text);
                if invalid > 0 {
                    warn!(url = %self.url, invalid, "feed lines that are not IPv4 addresses or ranges were ignored");
                }
                state.ips = Arc::new(list);
                false
            }
            FeedKind::Domains => {
                let (list, invalid) = Domains::from_lines(&text);
                if invalid > 0 {
                    warn!(url = %self.url, invalid, "feed lines that are not domain names were ignored");
                }
                let grew = !was_fresh || *state.domains != list;
                state.domains = Arc::new(list);
                grew
            }
        };
        state.fetched_at = Some(Instant::now());
        state.etag = etag;
        state.last_modified = last_modified;
        Ok(grew)
    }
}

#[cfg(test)]
pub(crate) mod testutil {
    use std::net::SocketAddr;
    use std::sync::Mutex;
    use std::sync::atomic::AtomicUsize;

    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    use super::*;
    use crate::config::FeedSource;

    pub const FAIL: &str = "FAIL";

    /// HTTP server publishing `body` with an ETag that changes with it, or answering 500 while
    /// `body` is `FAIL`. Counts full responses.
    pub struct FeedServer {
        pub addr: SocketAddr,
        body: Arc<Mutex<String>>,
        pub full_responses: Arc<AtomicUsize>,
    }

    impl FeedServer {
        pub async fn start(body: &str) -> Self {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let body = Arc::new(Mutex::new(body.to_owned()));
            let full = Arc::new(AtomicUsize::new(0));
            let (shared, counter) = (body.clone(), full.clone());
            tokio::spawn(async move {
                loop {
                    let (mut s, _) = listener.accept().await.unwrap();
                    let (shared, counter) = (shared.clone(), counter.clone());
                    tokio::spawn(async move {
                        let mut buf = Vec::new();
                        while !buf.windows(4).any(|w| w == b"\r\n\r\n") {
                            if s.read_buf(&mut buf).await.unwrap_or(0) == 0 {
                                return;
                            }
                        }
                        let request = String::from_utf8_lossy(&buf).to_ascii_lowercase();
                        let body = shared.lock().unwrap().clone();
                        let etag = format!("\"{}\"", body.len());
                        let response = if body == FAIL {
                            "HTTP/1.1 500 Error\r\ncontent-length: 0\r\n\r\n".to_owned()
                        } else if request.contains(&format!("if-none-match: {etag}")) {
                            "HTTP/1.1 304 Not Modified\r\ncontent-length: 0\r\n\r\n".to_owned()
                        } else {
                            counter.fetch_add(1, Ordering::SeqCst);
                            format!(
                                "HTTP/1.1 200 OK\r\netag: {etag}\r\ncontent-length: {}\r\n\r\n{body}",
                                body.len()
                            )
                        };
                        let _ = s.write_all(response.as_bytes()).await;
                    });
                }
            });
            Self {
                addr,
                body,
                full_responses: full,
            }
        }

        pub fn set(&self, body: &str) {
            *self.body.lock().unwrap() = body.to_owned();
        }

        pub fn url(&self) -> String {
            format!("http://{}/blocked.txt", self.addr)
        }

        pub fn feed(&self, max_age_secs: u64) -> Feed {
            feed_of(&[(self.url(), FeedKind::Ips)], max_age_secs)
        }
    }

    pub fn feed_of(sources: &[(String, FeedKind)], max_age_secs: u64) -> Feed {
        let cfg = RerouteConfig {
            feeds: sources
                .iter()
                .map(|(url, kind)| FeedSource {
                    url: url.clone(),
                    kind: *kind,
                })
                .collect(),
            feed_max_age_secs: max_age_secs,
            ..Default::default()
        };
        Feed::new(&cfg).unwrap().unwrap()
    }
}

#[cfg(test)]
mod tests {
    use super::testutil::{FAIL, FeedServer, feed_of};
    use super::*;

    fn ip(s: &str) -> Ipv4Addr {
        s.parse().unwrap()
    }

    #[tokio::test]
    async fn no_urls_means_no_feed() {
        assert!(Feed::new(&RerouteConfig::default()).unwrap().is_none());
    }

    #[tokio::test]
    async fn tracks_the_list_and_block_state() {
        let server = FeedServer::start("").await;
        let feed = server.feed(600);
        assert_eq!(feed.status(), FeedStatus::Unknown);

        feed.refresh().await.unwrap();
        assert_eq!(feed.status(), FeedStatus::Inactive);
        let epoch = feed.epoch();

        server.set("104.16.0.1\n104.17.0.0/16\n");
        feed.refresh().await.unwrap();
        assert_eq!(feed.status(), FeedStatus::Active);
        assert!(feed.lists(ip("104.16.0.1")));
        assert!(feed.lists(ip("104.17.3.4")));
        assert!(!feed.lists(ip("104.16.0.2")));
        assert_ne!(feed.epoch(), epoch, "a block started");

        server.set("");
        feed.refresh().await.unwrap();
        assert_eq!(feed.status(), FeedStatus::Inactive);
        assert!(!feed.lists(ip("104.16.0.1")));
    }

    #[tokio::test]
    async fn unchanged_lists_are_not_downloaded_again() {
        let server = FeedServer::start("104.16.0.1\n").await;
        let feed = server.feed(600);
        feed.refresh().await.unwrap();
        feed.refresh().await.unwrap();
        assert_eq!(server.full_responses.load(Ordering::SeqCst), 1);
        assert!(feed.lists(ip("104.16.0.1")));
    }

    #[tokio::test]
    async fn stale_lists_are_ignored() {
        let server = FeedServer::start("104.16.0.1\n").await;
        let feed = server.feed(0);
        feed.refresh().await.unwrap();
        tokio::time::sleep(Duration::from_millis(5)).await;
        assert_eq!(feed.status(), FeedStatus::Unknown);
        assert!(!feed.lists(ip("104.16.0.1")));
    }

    #[tokio::test]
    async fn failed_refreshes_keep_the_last_list() {
        let server = FeedServer::start("104.16.0.1\n").await;
        let feed = server.feed(600);
        feed.refresh().await.unwrap();
        let state = &feed.lists_state()[0];
        assert!(state.fresh && state.error.is_none());
        assert_eq!(state.entries, 1);
        server.set(FAIL);
        assert!(feed.refresh().await.is_err());
        assert_eq!(feed.status(), FeedStatus::Active);
        assert!(feed.lists(ip("104.16.0.1")));
        assert!(feed.lists_state()[0].error.is_some());
    }

    #[tokio::test]
    async fn several_lists_are_combined() {
        let digi = FeedServer::start("104.16.0.1\n").await;
        let movistar = FeedServer::start("").await;
        let feed = feed_of(
            &[(digi.url(), FeedKind::Ips), (movistar.url(), FeedKind::Ips)],
            600,
        );
        feed.refresh().await.unwrap();
        assert_eq!(
            feed.status(),
            FeedStatus::Active,
            "any non-empty list means a block"
        );
        assert!(feed.lists(ip("104.16.0.1")));

        digi.set("");
        movistar.set("104.16.0.2\n");
        feed.refresh().await.unwrap();
        assert!(!feed.lists(ip("104.16.0.1")));
        assert!(feed.lists(ip("104.16.0.2")));

        movistar.set("");
        feed.refresh().await.unwrap();
        assert_eq!(feed.status(), FeedStatus::Inactive);
    }

    #[tokio::test]
    async fn a_failing_list_does_not_hide_the_others() {
        let good = FeedServer::start("104.16.0.1\n").await;
        let bad = FeedServer::start(FAIL).await;
        let feed = feed_of(
            &[(bad.url(), FeedKind::Ips), (good.url(), FeedKind::Ips)],
            600,
        );
        let err = feed.refresh().await.unwrap_err();
        assert!(err.to_string().contains(&bad.addr.to_string()), "{err}");
        assert_eq!(feed.status(), FeedStatus::Active);
        assert!(feed.lists(ip("104.16.0.1")));
    }

    #[tokio::test]
    async fn domain_lists_do_not_signal_blocks() {
        let ips = FeedServer::start("").await;
        let domains = FeedServer::start("example.com\n").await;
        let feed = feed_of(
            &[
                (ips.url(), FeedKind::Ips),
                (domains.url(), FeedKind::Domains),
            ],
            600,
        );
        feed.refresh().await.unwrap();
        assert_eq!(feed.status(), FeedStatus::Inactive);
        assert!(feed.lists_domain("www.example.com"));
        assert!(!feed.lists_domain("example.org"));
        assert!(!feed.lists(ip("104.16.0.1")));

        let only_domains = feed_of(&[(domains.url(), FeedKind::Domains)], 600);
        only_domains.refresh().await.unwrap();
        assert_eq!(only_domains.status(), FeedStatus::Unknown);
    }

    #[tokio::test]
    async fn domains_epoch_changes_only_when_names_may_be_added() {
        let server = FeedServer::start("example.com\n").await;
        let feed = feed_of(&[(server.url(), FeedKind::Domains)], 600);
        feed.refresh().await.unwrap();
        let first = feed.domains_epoch();

        feed.refresh().await.unwrap();
        assert_eq!(feed.domains_epoch(), first, "not modified");

        server.set("www.example.org\n");
        feed.refresh().await.unwrap();
        assert_ne!(feed.domains_epoch(), first, "new content");
        assert!(feed.lists_domain("www.example.org"));
        assert!(!feed.lists_domain("example.com"));
    }

    #[tokio::test]
    async fn a_domain_list_back_in_date_changes_the_epoch() {
        let server = FeedServer::start("example.com\n").await;
        let feed = feed_of(&[(server.url(), FeedKind::Domains)], 0);
        feed.refresh().await.unwrap();
        let first = feed.domains_epoch();
        tokio::time::sleep(Duration::from_millis(5)).await;
        assert!(!feed.lists_domain("example.com"), "out of date");
        feed.refresh().await.unwrap();
        assert_ne!(feed.domains_epoch(), first);
    }
}
