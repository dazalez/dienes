//! HTTP endpoints for monitoring: `/metrics`, `/healthz` (alive) and `/readyz` (serving DNS),
//! and, when enabled, the web administration UI and its API (see `web.rs`).

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tracing::{debug, info};

use crate::metrics::METRICS;
use crate::web::Web;

const MAX_REQUEST_HEAD: usize = 8 * 1024;
const MAX_REQUEST_BODY: usize = 16 * 1024;

pub struct Admin {
    listener: TcpListener,
    web: Option<Arc<Web>>,
}

pub struct Request {
    pub method: String,
    pub path: String,
    pub query: String,
    headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl Request {
    /// `name` must be lowercase.
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(n, _)| n == name)
            .map(|(_, v)| v.as_str())
    }

    /// Value of a query string parameter, percent-decoded.
    pub fn param(&self, name: &str) -> Option<String> {
        self.query
            .split('&')
            .filter_map(|pair| pair.split_once('='))
            .find(|(k, _)| *k == name)
            .map(|(_, v)| percent_decode(v))
    }
}

pub struct Response {
    pub status: &'static str,
    pub content_type: &'static str,
    pub headers: Vec<(&'static str, String)>,
    pub body: Vec<u8>,
}

impl Response {
    pub fn new(status: &'static str, content_type: &'static str, body: impl Into<Vec<u8>>) -> Self {
        Self {
            status,
            content_type,
            headers: Vec::new(),
            body: body.into(),
        }
    }

    pub fn text(status: &'static str, body: &str) -> Self {
        Self::new(status, "text/plain", body)
    }

    pub fn with_header(mut self, name: &'static str, value: String) -> Self {
        self.headers.push((name, value));
        self
    }
}

impl Admin {
    pub async fn bind(addr: SocketAddr) -> Result<Self> {
        let listener = TcpListener::bind(addr)
            .await
            .with_context(|| format!("cannot listen on TCP {addr}"))?;
        Ok(Self {
            listener,
            web: None,
        })
    }

    /// Also serves the web administration UI and its API.
    pub fn with_web(self, web: Web) -> Self {
        Self {
            web: Some(Arc::new(web)),
            ..self
        }
    }

    pub fn addr(&self) -> SocketAddr {
        self.listener.local_addr().expect("bound TCP socket")
    }

    pub async fn serve(self) {
        let ui = if self.web.is_some() {
            " and web UI"
        } else {
            ""
        };
        info!(addr = %self.addr(), "metrics, health endpoints{ui} listening");
        if let Some(web) = &self.web {
            web.start();
        }
        loop {
            match self.listener.accept().await {
                Ok((stream, _)) => {
                    let web = self.web.clone();
                    tokio::spawn(async move {
                        let answered =
                            tokio::time::timeout(Duration::from_secs(5), respond(stream, web));
                        if let Ok(Err(e)) = answered.await {
                            debug!(error = %e, "admin request failed");
                        }
                    });
                }
                Err(e) => debug!(error = %e, "TCP accept error"),
            }
        }
    }
}

async fn respond(mut stream: TcpStream, web: Option<Arc<Web>>) -> Result<()> {
    let Some(request) = read_request(&mut stream).await? else {
        return Ok(());
    };
    let response = match (request.method.as_str(), request.path.as_str()) {
        ("GET", "/metrics") => {
            Response::new("200 OK", "text/plain; version=0.0.4", METRICS.render())
        }
        ("GET", "/healthz") => Response::text("200 OK", "ok\n"),
        ("GET", "/readyz") if METRICS.is_ready() => Response::text("200 OK", "ready\n"),
        ("GET", "/readyz") => Response::text("503 Service Unavailable", "starting\n"),
        _ => match &web {
            Some(web) => web.handle(&request).await,
            None => Response::text("404 Not Found", "not found\n"),
        },
    };
    let mut head = format!(
        "HTTP/1.1 {}\r\ncontent-type: {}\r\ncontent-length: {}\r\nconnection: close\r\n",
        response.status,
        response.content_type,
        response.body.len()
    );
    for (name, value) in &response.headers {
        head.push_str(&format!("{name}: {value}\r\n"));
    }
    head.push_str("\r\n");
    stream.write_all(head.as_bytes()).await?;
    if request.method != "HEAD" {
        stream.write_all(&response.body).await?;
    }
    stream.shutdown().await?;
    Ok(())
}

/// `None` when the client closed or sent more than the limits allow.
async fn read_request(stream: &mut TcpStream) -> Result<Option<Request>> {
    let mut buf = Vec::with_capacity(512);
    let head_end = loop {
        if let Some(end) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break end + 4;
        }
        if buf.len() > MAX_REQUEST_HEAD || stream.read_buf(&mut buf).await? == 0 {
            return Ok(None);
        }
    };
    let head = String::from_utf8_lossy(&buf[..head_end]).into_owned();
    let mut lines = head.split("\r\n");
    let mut words = lines.next().unwrap_or_default().split_whitespace();
    let method = words.next().unwrap_or_default().to_owned();
    let target = words.next().unwrap_or_default();
    let (path, query) = target.split_once('?').unwrap_or((target, ""));
    let headers: Vec<(String, String)> = lines
        .filter_map(|line| line.split_once(':'))
        .map(|(n, v)| (n.trim().to_ascii_lowercase(), v.trim().to_owned()))
        .collect();
    let length = headers
        .iter()
        .find(|(n, _)| n == "content-length")
        .and_then(|(_, v)| v.parse::<usize>().ok())
        .unwrap_or(0);
    if length > MAX_REQUEST_BODY {
        return Ok(None);
    }
    let mut body = buf.split_off(head_end);
    while body.len() < length {
        if stream.read_buf(&mut body).await? == 0 {
            return Ok(None);
        }
    }
    body.truncate(length);
    Ok(Some(Request {
        method,
        path: path.to_owned(),
        query: query.to_owned(),
        headers,
        body,
    }))
}

fn percent_decode(s: &str) -> String {
    let hex = |b: u8| char::from(b).to_digit(16).map(|d| d as u8);
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        let escaped = bytes
            .get(i + 1..i + 3)
            .and_then(|pair| Some(hex(pair[0])? << 4 | hex(pair[1])?));
        match (bytes[i], escaped) {
            (b'+', _) => out.push(b' '),
            (b'%', Some(b)) => {
                out.push(b);
                i += 2;
            }
            (b, _) => out.push(b),
        }
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    pub(crate) async fn request(addr: SocketAddr, raw: &str) -> String {
        let mut s = TcpStream::connect(addr).await.unwrap();
        s.write_all(raw.as_bytes()).await.unwrap();
        let mut out = String::new();
        s.read_to_string(&mut out).await.unwrap();
        out
    }

    async fn get(addr: SocketAddr, path: &str) -> String {
        request(addr, &format!("GET {path} HTTP/1.1\r\nHost: x\r\n\r\n")).await
    }

    #[tokio::test]
    async fn serves_health_and_metrics() {
        let admin = Admin::bind("127.0.0.1:0".parse().unwrap()).await.unwrap();
        let addr = admin.addr();
        tokio::spawn(admin.serve());

        assert!(get(addr, "/healthz").await.starts_with("HTTP/1.1 200"));
        let metrics = get(addr, "/metrics?x=1").await;
        assert!(metrics.starts_with("HTTP/1.1 200"));
        assert!(metrics.contains("# TYPE dienes_dns_queries_total counter"));
        assert!(get(addr, "/nope").await.starts_with("HTTP/1.1 404"));
        assert!(
            get(addr, "/api/overview").await.starts_with("HTTP/1.1 404"),
            "no web UI unless enabled"
        );

        METRICS.set_ready();
        assert!(get(addr, "/readyz").await.starts_with("HTTP/1.1 200"));
    }

    #[test]
    fn query_parameters_are_decoded() {
        let request = Request {
            method: "GET".into(),
            path: "/".into(),
            query: "q=a%2Eb+c&x=%zz&y=%4".into(),
            headers: Vec::new(),
            body: Vec::new(),
        };
        assert_eq!(request.param("q").as_deref(), Some("a.b c"));
        assert_eq!(request.param("x").as_deref(), Some("%zz"));
        assert_eq!(request.param("y").as_deref(), Some("%4"));
        assert_eq!(request.param("z"), None);
    }
}
