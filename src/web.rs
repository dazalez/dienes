//! The web administration UI: a login, a JSON API over `Stats` and the live state of the
//! components, and the single-page app built from `web/` and embedded at compile time.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail};
use serde::Deserialize;
use serde_json::{Value, json};
use tokio::sync::mpsc;

use crate::admin::{Request, Response};
use crate::config::{AdminConfig, FeedKind};
use crate::events::QueryEvent;
use crate::feed::{Feed, FeedStatus};
use crate::metrics::METRICS;
use crate::proxy::Proxy;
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
        cfg: &AdminConfig,
        credentials: Credentials,
        stats: Arc<Stats>,
        events: Option<mpsc::Receiver<QueryEvent>>,
        sources: Sources,
    ) -> Self {
        Self {
            stats,
            events: Mutex::new(events),
            auth: Auth {
                credentials,
                ttl: Duration::from_secs(cfg.session_ttl_secs.max(60)),
                sessions: Mutex::default(),
            },
            sources,
        }
    }

    /// Starts sampling the counters and collecting query events.
    pub fn start(&self) {
        tokio::spawn(self.stats.clone().sample());
        if let Some(rx) = self.events.lock().unwrap().take() {
            tokio::spawn(self.stats.clone().collect(rx));
        }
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
            ("GET", "queries") => ok(self.queries(req)),
            ("GET", "routing") => ok(self.routing()),
            ("GET", "detector") => ok(self.detector()),
            _ => error("404 Not Found", "no such endpoint"),
        };
        response.with_header("cache-control", "no-store".into())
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
            self.auth.sessions.lock().unwrap().remove(token);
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
            "tunnels_active": METRICS.forwards_active(),
            "events_dropped": METRICS.snapshot().events_dropped,
        })
    }

    fn queries(&self, req: &Request) -> Value {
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
        let page = self.stats.queries(&filter);
        json!({
            "enabled": self.stats.query_log_enabled(),
            "total": page.total,
            "items": page.items,
        })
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
                .with_context(|| format!("[admin] enabled needs the {name} environment variable"))
        };
        let username = var("DIENES_ADMIN_USERNAME")?;
        let password = var("DIENES_ADMIN_PASSWORD")?;
        if password.len() < 8 {
            bail!("DIENES_ADMIN_PASSWORD must be at least 8 characters long");
        }
        Ok(Self { username, password })
    }
}

struct Auth {
    credentials: Credentials,
    ttl: Duration,
    /// Token → expiry.
    sessions: Mutex<HashMap<String, Instant>>,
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
        let mut sessions = self.sessions.lock().unwrap();
        sessions.retain(|_, expiry| *expiry > now);
        sessions.insert(token.clone(), now + self.ttl);
        Some(token)
    }

    fn is_valid(&self, req: &Request) -> bool {
        session_token(req).is_some_and(|token| {
            self.sessions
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
        let cfg = Config::default();
        let resolver = Arc::new(Resolver::new(
            Upstream::new(&cfg.upstream).unwrap(),
            None,
            &cfg.cache,
        ));
        let stats = Arc::new(Stats::new(vec!["a.example".into()], 10, 10));
        let web = Web::new(
            &cfg.admin,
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
            },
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
        assert!(overview.contains("\"step_secs\":10"));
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
}
