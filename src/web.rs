//! The web administration UI: a login, a JSON API over `Stats` and the live state of the
//! components, and the single-page app built from `web/` and embedded at compile time.

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail};
use serde::Deserialize;
use serde_json::{Value, json};
use tokio::sync::mpsc;
use tracing::warn;

use crate::admin::{Request, Response};
use crate::config::WebConfig;
use crate::events::QueryEvent;
use crate::feed::FeedKind;
use crate::feed::{Feed, FeedStatus};
use crate::metrics::METRICS;
use crate::proxy::Proxy;
use crate::reload::ConfigFile;
use crate::resolver::Resolver;
use crate::routes::RouteTable;
use crate::stats::{QueryFilter, Range, Stats};

mod assets {
    include!(concat!(env!("OUT_DIR"), "/web_assets.rs"));
}

const SESSION_COOKIE: &str = "dienes_session";
const FAILED_LOGIN_DELAY: Duration = Duration::from_secs(1);
const MAX_PAGE: usize = 500;
const MAX_VERDICTS: usize = 2_000;
const SECURITY_HEADERS: [(&str, &str); 3] = [
    ("x-content-type-options", "nosniff"),
    ("referrer-policy", "no-referrer"),
    // naive-ui injects its styles at run time.
    (
        "content-security-policy",
        "default-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; frame-ancestors 'none'",
    ),
];

/// What the API reads besides `Stats`.
pub struct Sources {
    pub resolver: Arc<Resolver>,
    pub routes: Option<Arc<RouteTable>>,
    pub proxy: Option<Arc<Proxy>>,
    pub feed: Option<Arc<Feed>>,
    pub config_file: Option<Arc<ConfigFile>>,
}

pub struct Web {
    stats: Arc<Stats>,
    events: Mutex<Option<mpsc::Receiver<QueryEvent>>>,
    auth: Auth,
    sources: Sources,
}

impl Web {
    /// `events`: the query events to log, when the query log is enabled.
    pub fn new(
        cfg: &WebConfig,
        credentials: Credentials,
        stats: Arc<Stats>,
        events: Option<mpsc::Receiver<QueryEvent>>,
        sources: Sources,
        sessions: Arc<Sessions>,
    ) -> Self {
        Self {
            stats,
            events: Mutex::new(events),
            auth: Auth {
                credentials,
                ttl: cfg.session_lifetime.max(Duration::from_secs(60)),
                sessions,
            },
            sources,
        }
    }

    /// Samples the counters and collects query events, until dropped.
    pub async fn run(&self) {
        let events = self.events.lock().unwrap().take();
        let collect = async {
            if let Some(rx) = events {
                self.stats.clone().collect(rx).await;
            }
        };
        tokio::join!(self.stats.clone().sample(), collect);
    }

    pub async fn handle(&self, req: &Request) -> Response {
        let mut response = match req.path.strip_prefix("/api/") {
            Some(route) => self.api(route, req).await,
            None if matches!(req.method.as_str(), "GET" | "HEAD") => asset(&req.path),
            None => Response::text("405 Method Not Allowed", "method not allowed\n"),
        };
        for (name, value) in SECURITY_HEADERS {
            response = response.with_header(name, value.to_owned());
        }
        response
    }

    async fn api(&self, route: &str, req: &Request) -> Response {
        let response = match (req.method.as_str(), route) {
            ("POST", "login") => return self.login(req).await,
            ("POST", "logout") => return self.logout(req),
            _ if !self.auth.is_valid(req) => error("401 Unauthorized", "not logged in"),
            ("GET", "session") => ok(json!({
                "username": self.auth.credentials.username,
                "version": env!("CARGO_PKG_VERSION"),
            })),
            ("GET", "status") => ok(self.status()),
            ("GET", "overview") => {
                match Range::parse(&req.param("range").unwrap_or_else(|| "24h".into())) {
                    Some(range) => ok(self.stats.overview(range)),
                    None => error("400 Bad Request", "range must be 1h, 24h, 7d or 30d"),
                }
            }
            ("GET", "queries") => self.queries(req).await,
            ("GET", "backup") => self.export().await,
            ("POST", "backup") => self.import(req).await,
            ("POST", "backup/prune") => self.prune(req).await,
            ("GET", "routing") => ok(self.routing()),
            ("GET", "detector") => ok(self.detector()),
            ("GET", "config") => self.config().await,
            ("POST", "config") => self.save_config(req, true).await,
            ("POST", "config/validate") => self.save_config(req, false).await,
            _ => error("404 Not Found", "no such endpoint"),
        };
        response.with_header("cache-control", "no-store".into())
    }

    /// Where to write the body of an upload, or why it is refused; `None` for other requests.
    pub fn upload_target(&self, req: &Request) -> Option<Result<PathBuf, Response>> {
        if (req.method.as_str(), req.path.as_str()) != ("POST", "/api/backup") {
            return None;
        }
        // As with the login: a cross-site request cannot send this type without a preflight.
        let is_binary = req
            .header("content-type")
            .is_some_and(|t| t.starts_with("application/octet-stream"));
        Some(match self.stats.store() {
            _ if !self.auth.is_valid(req) => Err(error("401 Unauthorized", "not logged in")),
            _ if !is_binary => Err(error(
                "415 Unsupported Media Type",
                "expected application/octet-stream",
            )),
            Some(store) => Ok(store.temp_path("import")),
            None => Err(error("409 Conflict", "storage is off")),
        })
    }

    async fn export(&self) -> Response {
        let Some(store) = self.stats.store().cloned() else {
            return error("409 Conflict", "storage is off");
        };
        match tokio::task::spawn_blocking(move || store.export()).await {
            Ok(Ok(file)) => Response::new("200 OK", "application/vnd.sqlite3", Vec::new())
                .with_file(file)
                .with_header("content-disposition", "attachment".into()),
            Ok(Err(e)) => {
                warn!(error = %e, "cannot export the database");
                error("500 Internal Server Error", "cannot export the database")
            }
            Err(_) => error("500 Internal Server Error", "cannot export the database"),
        }
    }

    async fn import(&self, req: &Request) -> Response {
        let (Some(store), Some(upload)) = (self.stats.store().cloned(), &req.upload) else {
            return error("400 Bad Request", "expected a backup file");
        };
        let path = upload.path().to_owned();
        let stats = self.stats.clone();
        let resolver = self.sources.resolver.clone();
        let imported = tokio::task::spawn_blocking(move || -> Result<()> {
            store.import(&path)?;
            stats.reload()?;
            if let Some(policy) = resolver.policy() {
                policy.detector().reload(&store)?;
            }
            Ok(())
        })
        .await;
        match imported {
            Ok(Ok(())) => ok(json!({})),
            Ok(Err(e)) => error("400 Bad Request", &format!("{e:#}")),
            Err(_) => error("500 Internal Server Error", "the import failed"),
        }
    }

    async fn prune(&self, req: &Request) -> Response {
        let Some(store) = self.stats.store().cloned() else {
            return error("409 Conflict", "storage is off");
        };
        if !req
            .header("content-type")
            .is_some_and(|t| t.starts_with("application/json"))
        {
            return error("415 Unsupported Media Type", "expected application/json");
        }
        let stats = self.stats.clone();
        let pruned = tokio::task::spawn_blocking(move || -> Result<u64> {
            store.prune()?;
            stats.reload()?;
            Ok(store.size())
        });
        match pruned.await {
            Ok(Ok(size)) => ok(json!({ "size_bytes": size })),
            Ok(Err(e)) => {
                warn!(error = %e, "cannot prune the database");
                error("500 Internal Server Error", "cannot prune the database")
            }
            Err(_) => error("500 Internal Server Error", "cannot prune the database"),
        }
    }

    async fn config(&self) -> Response {
        let Some(file) = &self.sources.config_file else {
            return ok(json!({ "file": null }));
        };
        match file.status().await {
            Ok(status) => ok(json!({ "file": status })),
            Err(e) => error("500 Internal Server Error", &format!("{e:#}")),
        }
    }

    /// Checks the configuration sent and, when `save`, writes it to the file.
    async fn save_config(&self, req: &Request, save: bool) -> Response {
        #[derive(Deserialize)]
        struct Save {
            text: String,
        }
        let Some(file) = &self.sources.config_file else {
            return error(
                "409 Conflict",
                "dienes was started without a configuration file",
            );
        };
        // As with the login, a JSON body rules out cross-site requests.
        let is_json = req
            .header("content-type")
            .is_some_and(|t| t.starts_with("application/json"));
        let Some(sent) = serde_json::from_slice::<Save>(&req.body)
            .ok()
            .filter(|_| is_json)
        else {
            return error("400 Bad Request", "expected the configuration as JSON text");
        };
        let checked = match save {
            true => file.write(&sent.text).await,
            false => crate::reload::parse(&sent.text).map(drop),
        };
        match checked {
            Ok(()) => ok(json!({})),
            Err(e) => error("400 Bad Request", &format!("{e:#}")),
        }
    }

    async fn login(&self, req: &Request) -> Response {
        #[derive(Deserialize)]
        struct Login {
            username: String,
            password: String,
        }
        // A JSON body cannot be sent cross-site without a CORS preflight, which is never
        // granted: together with SameSite cookies this rules out cross-site requests.
        let is_json = req
            .header("content-type")
            .is_some_and(|t| t.starts_with("application/json"));
        let Some(login) = serde_json::from_slice::<Login>(&req.body)
            .ok()
            .filter(|_| is_json)
        else {
            return error("400 Bad Request", "expected a JSON username and password");
        };
        match self.auth.login(&login.username, &login.password) {
            Some(token) => ok(json!({ "username": login.username })).with_header(
                "set-cookie",
                format!(
                    "{SESSION_COOKIE}={token}; Path=/; HttpOnly; SameSite=Strict; Max-Age={}",
                    self.auth.ttl.as_secs()
                ),
            ),
            None => {
                tokio::time::sleep(FAILED_LOGIN_DELAY).await;
                error("401 Unauthorized", "wrong username or password")
            }
        }
    }

    fn logout(&self, req: &Request) -> Response {
        if let Some(token) = session_token(req) {
            self.auth.sessions.0.lock().unwrap().remove(token);
        }
        ok(json!({})).with_header(
            "set-cookie",
            format!("{SESSION_COOKIE}=; Path=/; HttpOnly; SameSite=Strict; Max-Age=0"),
        )
    }

    fn status(&self) -> Value {
        let s = &self.sources;
        json!({
            "version": env!("CARGO_PKG_VERSION"),
            "uptime_secs": self.stats.uptime().as_secs(),
            "rerouting": s.resolver.policy().is_some(),
            "query_log": self.stats.query_log_enabled(),
            "upstreams": self.stats.upstreams(),
            "proxy": s.proxy.as_ref().map(|p| json!({
                "address": p.addr(),
                "healthy": p.is_healthy(),
                "checked": p.checked(),
            })),
            "feed": s.feed.as_ref().filter(|f| f.lists_state().iter().any(|l| l.kind == FeedKind::Ips)).map(|f| match f.status() {
                FeedStatus::Unknown => "unknown",
                FeedStatus::Inactive => "inactive",
                FeedStatus::Active => "active",
            }),
            "storage": self.stats.store().map(|store| json!({
                "size_bytes": store.size(),
                "retention_secs": store.retention().as_secs(),
            })),
            "tunnels_active": METRICS.forwards_active(),
            "events_dropped": METRICS.snapshot().events_dropped,
        })
    }

    async fn queries(&self, req: &Request) -> Response {
        let non_empty = |name| req.param(name).filter(|v| !v.is_empty());
        let filter = QueryFilter {
            search: non_empty("search").map(|s| s.to_ascii_lowercase()),
            decision: non_empty("decision"),
            path: non_empty("path"),
            qtype: non_empty("qtype").and_then(|t| t.parse().ok()),
            offset: non_empty("offset")
                .and_then(|o| o.parse().ok())
                .unwrap_or(0),
            limit: non_empty("limit")
                .and_then(|l| l.parse().ok())
                .unwrap_or(50)
                .min(MAX_PAGE),
        };
        match self.stats.queries(filter).await {
            Ok(page) => ok(json!({
                "enabled": self.stats.query_log_enabled(),
                "total": page.total,
                "items": page.items,
            })),
            Err(e) => {
                warn!(error = %e, "cannot read the query log");
                error("500 Internal Server Error", "cannot read the query log")
            }
        }
    }

    fn routing(&self) -> Value {
        let mut routes = self
            .sources
            .routes
            .as_ref()
            .map(|r| r.entries())
            .unwrap_or_default();
        routes.sort_unstable_by(|a, b| a.0.cmp(&b.0));
        let routes: Vec<Value> = routes
            .into_iter()
            .map(|(name, ips, left)| {
                json!({ "name": name, "addresses": &*ips, "expires_in_secs": left.as_secs() })
            })
            .collect();
        json!({
            "enabled": self.sources.routes.is_some(),
            "routes": routes,
            "connections": self.stats.connections(),
        })
    }

    fn detector(&self) -> Value {
        let mut verdicts = self
            .sources
            .resolver
            .policy()
            .map(|p| p.detector().verdicts())
            .unwrap_or_default();
        let mut counts = [0usize; 3];
        for (_, verdict, ..) in &verdicts {
            counts[*verdict as usize] += 1;
        }
        verdicts.sort_unstable_by_key(|(_, _, age, _)| *age);
        verdicts.truncate(MAX_VERDICTS);
        let verdicts: Vec<Value> = verdicts
            .into_iter()
            .map(|(ip, verdict, age, ttl)| {
                json!({
                    "ip": ip,
                    "verdict": verdict.name(),
                    "age_secs": age.as_secs(),
                    "expires_in_secs": ttl.saturating_sub(age).as_secs(),
                })
            })
            .collect();
        let feeds: Vec<Value> = self
            .sources
            .feed
            .as_ref()
            .map(|f| f.lists_state())
            .unwrap_or_default()
            .into_iter()
            .map(|l| {
                json!({
                    "url": l.url,
                    "type": match l.kind {
                        FeedKind::Ips => "ips",
                        FeedKind::Domains => "domains",
                    },
                    "fresh": l.fresh,
                    "age_secs": l.age.map(|a| a.as_secs()),
                    "entries": l.entries,
                    "error": l.error,
                })
            })
            .collect();
        json!({
            "enabled": self.sources.resolver.policy().is_some(),
            "counts": { "reachable": counts[0], "blocked": counts[1], "down": counts[2] },
            "verdicts": verdicts,
            "feeds": feeds,
        })
    }
}

pub struct Credentials {
    pub username: String,
    pub password: String,
}

impl Credentials {
    pub fn from_env() -> Result<Self> {
        let var = |name| {
            std::env::var(name)
                .ok()
                .filter(|v| !v.is_empty())
                .with_context(|| format!("[web] enabled needs the {name} environment variable"))
        };
        let username = var("DIENES_ADMIN_USERNAME")?;
        let password = var("DIENES_ADMIN_PASSWORD")?;
        if password.len() < 8 {
            bail!("DIENES_ADMIN_PASSWORD must be at least 8 characters long");
        }
        Ok(Self { username, password })
    }
}

/// Logins, kept across configuration reloads.
#[derive(Default)]
pub struct Sessions(Mutex<HashMap<String, Instant>>);

struct Auth {
    credentials: Credentials,
    ttl: Duration,
    sessions: Arc<Sessions>,
}

impl Auth {
    fn login(&self, username: &str, password: &str) -> Option<String> {
        // Both comparisons always run, in time independent of where the inputs differ.
        let user_ok = constant_time_eq(username.as_bytes(), self.credentials.username.as_bytes());
        let pass_ok = constant_time_eq(password.as_bytes(), self.credentials.password.as_bytes());
        if !(user_ok & pass_ok) {
            return None;
        }
        let mut bytes = [0u8; 32];
        getrandom::getrandom(&mut bytes).ok()?;
        let token: String = bytes.iter().map(|b| format!("{b:02x}")).collect();
        let now = Instant::now();
        let mut sessions = self.sessions.0.lock().unwrap();
        sessions.retain(|_, expiry| *expiry > now);
        sessions.insert(token.clone(), now + self.ttl);
        Some(token)
    }

    fn is_valid(&self, req: &Request) -> bool {
        session_token(req).is_some_and(|token| {
            self.sessions
                .0
                .lock()
                .unwrap()
                .get(token)
                .is_some_and(|expiry| *expiry > Instant::now())
        })
    }
}

fn session_token(req: &Request) -> Option<&str> {
    req.header("cookie")?
        .split(';')
        .filter_map(|c| c.trim().split_once('='))
        .find(|(name, _)| *name == SESSION_COOKIE)
        .map(|(_, token)| token)
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    let mut diff = a.len() ^ b.len();
    for (i, &x) in a.iter().enumerate() {
        diff |= usize::from(x ^ b.get(i).copied().unwrap_or(!x));
    }
    diff == 0
}

fn ok(value: impl serde::Serialize) -> Response {
    let body = serde_json::to_vec(&value).unwrap_or_default();
    Response::new("200 OK", "application/json", body)
}

fn error(status: &'static str, message: &str) -> Response {
    let body = serde_json::to_vec(&json!({ "error": message })).unwrap_or_default();
    Response::new(status, "application/json", body).with_header("cache-control", "no-store".into())
}

/// Files of the built UI; any other path without an extension is a route of the app.
fn asset(path: &str) -> Response {
    if assets::ASSETS.is_empty() {
        return Response::text(
            "503 Service Unavailable",
            "The web UI was not built into this binary: run `npm ci && npm run build` in web/ and build dienes again.\n",
        );
    }
    let find = |p: &str| assets::ASSETS.iter().find(|(route, ..)| *route == p);
    let is_route = !path.rsplit('/').next().unwrap_or_default().contains('.');
    let found = find(path).or_else(|| is_route.then(|| find("/index.html")).flatten());
    match found {
        Some((route, content_type, bytes)) => {
            // Vite puts a content hash in every file name under /assets/.
            let cache = if route.starts_with("/assets/") {
                "public, max-age=31536000, immutable"
            } else {
                "no-cache"
            };
            Response::new("200 OK", content_type, *bytes).with_header("cache-control", cache.into())
        }
        None => Response::text("404 Not Found", "not found\n"),
    }
}

#[cfg(test)]
mod tests {
    use std::net::SocketAddr;

    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpStream;

    use super::*;
    use crate::admin::Admin;
    use crate::config::Config;
    use crate::upstream::Upstream;

    async fn serve() -> SocketAddr {
        serve_stats(Stats::new(vec!["a.example".into()], 10, 10)).await
    }

    async fn serve_stats(stats: Stats) -> SocketAddr {
        serve_with(stats, None, Arc::default()).await
    }

    async fn serve_with(
        stats: Stats,
        config_file: Option<Arc<ConfigFile>>,
        sessions: Arc<Sessions>,
    ) -> SocketAddr {
        let cfg = Config::default();
        let resolver = Arc::new(Resolver::new(
            Upstream::new(&cfg.upstream).unwrap(),
            None,
            &cfg.cache,
        ));
        let stats = Arc::new(stats);
        let web = Web::new(
            &cfg.web,
            Credentials {
                username: "admin".into(),
                password: "correct horse".into(),
            },
            stats,
            None,
            Sources {
                resolver,
                routes: None,
                proxy: None,
                feed: None,
                config_file,
            },
            sessions,
        );
        let admin = Admin::bind("127.0.0.1:0".parse().unwrap())
            .await
            .unwrap()
            .with_web(web);
        let addr = admin.addr();
        tokio::spawn(admin.serve());
        addr
    }

    async fn send(addr: SocketAddr, raw: String) -> String {
        let mut s = TcpStream::connect(addr).await.unwrap();
        s.write_all(raw.as_bytes()).await.unwrap();
        let mut out = String::new();
        s.read_to_string(&mut out).await.unwrap();
        out
    }

    async fn get(addr: SocketAddr, path: &str, cookie: &str) -> String {
        send(
            addr,
            format!("GET {path} HTTP/1.1\r\nHost: x\r\nCookie: {cookie}\r\n\r\n"),
        )
        .await
    }

    async fn login(addr: SocketAddr, user: &str, pass: &str) -> String {
        let body = json!({ "username": user, "password": pass }).to_string();
        send(
            addr,
            format!(
                "POST /api/login HTTP/1.1\r\nHost: x\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
                body.len()
            ),
        )
        .await
    }

    async fn post(addr: SocketAddr, path: &str, cookie: &str, kind: &str, body: &str) -> String {
        send(
            addr,
            format!(
                "POST {path} HTTP/1.1\r\nHost: x\r\nCookie: {cookie}\r\nContent-Type: {kind}\r\nContent-Length: {}\r\n\r\n{body}",
                body.len()
            ),
        )
        .await
    }

    fn cookie_of(response: &str) -> String {
        response
            .lines()
            .find_map(|l| l.strip_prefix("set-cookie: "))
            .and_then(|c| c.split(';').next())
            .unwrap()
            .to_owned()
    }

    #[tokio::test]
    async fn the_api_needs_a_login() {
        let addr = serve().await;
        let denied = get(addr, "/api/overview", "").await;
        assert!(denied.starts_with("HTTP/1.1 401"), "{denied}");
        let forged = get(addr, "/api/status", "dienes_session=00").await;
        assert!(forged.starts_with("HTTP/1.1 401"));

        assert!(
            login(addr, "admin", "wrong")
                .await
                .starts_with("HTTP/1.1 401")
        );
        assert!(
            login(addr, "nobody", "correct horse")
                .await
                .starts_with("HTTP/1.1 401")
        );
        let ok = login(addr, "admin", "correct horse").await;
        assert!(ok.starts_with("HTTP/1.1 200"), "{ok}");
        assert!(ok.contains("HttpOnly; SameSite=Strict"));
        let cookie = cookie_of(&ok);

        let overview = get(addr, "/api/overview?range=1h", &cookie).await;
        assert!(overview.starts_with("HTTP/1.1 200"), "{overview}");
        assert!(overview.contains("\"step_secs\":60"));
        let status = get(addr, "/api/status", &cookie).await;
        assert!(status.contains("\"rerouting\":false"));
        assert!(status.contains("\"upstreams\":[\"a.example\"]"));
        let queries = get(addr, "/api/queries?search=a%2Eb&limit=5", &cookie).await;
        assert!(queries.contains("\"total\":0"));
        let bad = get(addr, "/api/overview?range=1y", &cookie).await;
        assert!(bad.starts_with("HTTP/1.1 400"));
        for path in ["/api/routing", "/api/detector", "/api/session"] {
            assert!(get(addr, path, &cookie).await.starts_with("HTTP/1.1 200"));
        }

        let logout = send(
            addr,
            format!("POST /api/logout HTTP/1.1\r\nHost: x\r\nCookie: {cookie}\r\n\r\n"),
        )
        .await;
        assert!(logout.contains("Max-Age=0"));
        assert!(
            get(addr, "/api/status", &cookie)
                .await
                .starts_with("HTTP/1.1 401")
        );
    }

    async fn send_bytes(addr: SocketAddr, head: String, body: &[u8]) -> (String, Vec<u8>) {
        let mut s = TcpStream::connect(addr).await.unwrap();
        s.write_all(head.as_bytes()).await.unwrap();
        s.write_all(body).await.unwrap();
        let mut out = Vec::new();
        s.read_to_end(&mut out).await.unwrap();
        let end = out.windows(4).position(|w| w == b"\r\n\r\n").unwrap() + 4;
        let body = out.split_off(end);
        (String::from_utf8(out).unwrap(), body)
    }

    fn upload_head(cookie: &str, content_type: &str, length: usize) -> String {
        format!(
            "POST /api/backup HTTP/1.1\r\nHost: x\r\nCookie: {cookie}\r\n\
             Content-Type: {content_type}\r\nContent-Length: {length}\r\n\r\n"
        )
    }

    #[tokio::test]
    async fn backups_export_and_import_back() {
        let db = crate::store::testutil::TestDb::new();
        let store = db.open();
        let stats = Stats::new(vec!["a.example".into()], 10, 10)
            .with_store(store.clone())
            .unwrap();
        let addr = serve_stats(stats).await;
        let cookie = cookie_of(&login(addr, "admin", "correct horse").await);

        let status = get(addr, "/api/status", &cookie).await;
        assert!(status.contains("\"retention_secs\":1296000"), "{status}");
        let get_backup = format!("GET /api/backup HTTP/1.1\r\nHost: x\r\nCookie: {cookie}\r\n\r\n");
        let (head, backup) = send_bytes(addr, get_backup, b"").await;
        assert!(head.starts_with("HTTP/1.1 200"), "{head}");
        assert!(head.contains("content-disposition: attachment"));
        assert!(backup.starts_with(b"SQLite format 3\0"));

        let octet = "application/octet-stream";
        let (head, _) = send_bytes(addr, upload_head(&cookie, octet, backup.len()), &backup).await;
        assert!(head.starts_with("HTTP/1.1 200"), "{head}");
        let (head, body) = send_bytes(addr, upload_head(&cookie, octet, 4), b"junk").await;
        assert!(head.starts_with("HTTP/1.1 400"), "{head}");
        assert!(String::from_utf8_lossy(&body).contains("not a SQLite database"));

        let (head, _) = send_bytes(addr, upload_head("", octet, 4), b"junk").await;
        assert!(head.starts_with("HTTP/1.1 401"), "{head}");
        let (head, _) = send_bytes(
            addr,
            upload_head(&cookie, "multipart/form-data", 4),
            b"junk",
        )
        .await;
        assert!(head.starts_with("HTTP/1.1 415"), "{head}");
        let leftovers = std::fs::read_dir(&db.dir).unwrap().filter(|e| {
            e.as_ref()
                .unwrap()
                .file_name()
                .to_string_lossy()
                .contains(".import-")
        });
        assert_eq!(leftovers.count(), 0, "uploads are removed");
    }

    #[tokio::test]
    async fn the_database_is_pruned_on_demand() {
        let db = crate::store::testutil::TestDb::new();
        let store = db.open();
        let stats = Stats::new(vec!["a.example".into()], 10, 10)
            .with_store(store)
            .unwrap();
        let addr = serve_stats(stats).await;
        let cookie = cookie_of(&login(addr, "admin", "correct horse").await);
        let prune = |cookie: &str, content_type: &str| {
            format!(
                "POST /api/backup/prune HTTP/1.1\r\nHost: x\r\nCookie: {cookie}\r\n\
                 Content-Type: {content_type}\r\nContent-Length: 2\r\n\r\n"
            )
        };

        let (head, body) = send_bytes(addr, prune(&cookie, "application/json"), b"{}").await;
        assert!(head.starts_with("HTTP/1.1 200"), "{head}");
        assert!(String::from_utf8_lossy(&body).contains("\"size_bytes\""));
        let (head, _) = send_bytes(addr, prune(&cookie, "text/plain"), b"{}").await;
        assert!(head.starts_with("HTTP/1.1 415"), "{head}");
        let (head, _) = send_bytes(addr, prune("", "application/json"), b"{}").await;
        assert!(head.starts_with("HTTP/1.1 401"), "{head}");
    }

    #[tokio::test]
    async fn without_storage_there_is_no_backup() {
        let addr = serve().await;
        let cookie = cookie_of(&login(addr, "admin", "correct horse").await);
        assert!(
            get(addr, "/api/backup", &cookie)
                .await
                .starts_with("HTTP/1.1 409")
        );
        assert!(
            get(addr, "/api/status", &cookie)
                .await
                .contains("\"storage\":null")
        );
    }

    #[tokio::test]
    async fn a_login_must_be_json() {
        let addr = serve().await;
        let body = "username=admin&password=correct+horse";
        let form = send(
            addr,
            format!(
                "POST /api/login HTTP/1.1\r\nHost: x\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\n\r\n{body}",
                body.len()
            ),
        )
        .await;
        assert!(form.starts_with("HTTP/1.1 400"));
    }

    #[tokio::test]
    async fn app_routes_get_the_app_and_files_are_cached() {
        let addr = serve().await;
        let page = get(addr, "/queries", "").await;
        if assets::ASSETS.is_empty() {
            assert!(page.starts_with("HTTP/1.1 503"));
            return;
        }
        assert!(page.starts_with("HTTP/1.1 200"));
        assert!(page.contains("content-type: text/html"));
        assert!(
            get(addr, "/missing.js", "")
                .await
                .starts_with("HTTP/1.1 404")
        );
    }

    #[test]
    fn equal_secrets_compare_equal() {
        assert!(constant_time_eq(b"secret", b"secret"));
        assert!(!constant_time_eq(b"secret", b"secreT"));
        assert!(!constant_time_eq(b"secret", b"secret!"));
        assert!(!constant_time_eq(b"", b"x"));
        assert!(constant_time_eq(b"", b""));
    }

    #[tokio::test]
    async fn the_configuration_file_is_shown_and_written() {
        let path = std::env::temp_dir().join(format!("dienes-web-{}.toml", std::process::id()));
        std::fs::write(&path, "[cache]\ncapacity = 10\n").unwrap();
        let (file, _) = ConfigFile::load(path.clone()).unwrap();
        let stats = Stats::new(Vec::new(), 10, 10);
        let addr = serve_with(stats, Some(Arc::new(file)), Arc::default()).await;
        let cookie = cookie_of(&login(addr, "admin", "correct horse").await);

        let shown = get(addr, "/api/config", &cookie).await;
        assert!(shown.contains("capacity = 10"), "{shown}");
        assert!(shown.contains("\"applied\":true") && shown.contains("\"writable\":true"));

        let save = |text: &str| json!({ "text": text }).to_string();
        let valid = post(
            addr,
            "/api/config/validate",
            &cookie,
            "application/json",
            &save(""),
        )
        .await;
        assert!(valid.starts_with("HTTP/1.1 200"), "{valid}");
        let typo = post(
            addr,
            "/api/config",
            &cookie,
            "application/json",
            &save("[cache]\nmax_entriez = 1\n"),
        )
        .await;
        assert!(
            typo.starts_with("HTTP/1.1 400") && typo.contains("max_entriez"),
            "{typo}"
        );
        let text = "[cache]\ncapacity = 20\n";
        let cross_site = post(addr, "/api/config", &cookie, "text/plain", &save(text)).await;
        assert!(cross_site.starts_with("HTTP/1.1 400"));
        assert!(
            post(addr, "/api/config", "", "application/json", &save(text))
                .await
                .starts_with("HTTP/1.1 401")
        );
        assert_eq!(
            std::fs::read_to_string(&path).unwrap(),
            "[cache]\ncapacity = 10\n"
        );

        let saved = post(
            addr,
            "/api/config",
            &cookie,
            "application/json",
            &save(text),
        )
        .await;
        assert!(saved.starts_with("HTTP/1.1 200"), "{saved}");
        assert_eq!(std::fs::read_to_string(&path).unwrap(), text);
        assert!(
            get(addr, "/api/config", &cookie)
                .await
                .contains("\"applied\":false")
        );
        let _ = std::fs::remove_file(path);
    }

    #[tokio::test]
    async fn without_a_file_there_is_no_configuration_to_edit() {
        let addr = serve().await;
        let cookie = cookie_of(&login(addr, "admin", "correct horse").await);
        assert!(
            get(addr, "/api/config", &cookie)
                .await
                .contains("{\"file\":null}")
        );
        let save = post(
            addr,
            "/api/config",
            &cookie,
            "application/json",
            "{\"text\":\"\"}",
        )
        .await;
        assert!(save.starts_with("HTTP/1.1 409"), "{save}");
    }

    #[tokio::test]
    async fn logins_outlive_a_reload() {
        let sessions = Arc::new(Sessions::default());
        let stats = || Stats::new(Vec::new(), 10, 10);
        let before = serve_with(stats(), None, sessions.clone()).await;
        let cookie = cookie_of(&login(before, "admin", "correct horse").await);
        let after = serve_with(stats(), None, sessions).await;
        assert!(
            get(after, "/api/status", &cookie)
                .await
                .starts_with("HTTP/1.1 200")
        );
    }
}
