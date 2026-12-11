//! HTTP endpoints for monitoring: `/metrics`, `/healthz` (alive) and `/readyz` (serving DNS).

use std::net::SocketAddr;
use std::time::Duration;

use anyhow::{Context, Result};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tracing::{debug, info};

use crate::metrics::METRICS;

const MAX_REQUEST_HEAD: usize = 8 * 1024;

pub struct Admin {
    listener: TcpListener,
}

impl Admin {
    pub async fn bind(addr: SocketAddr) -> Result<Self> {
        let listener = TcpListener::bind(addr)
            .await
            .with_context(|| format!("cannot listen on TCP {addr}"))?;
        Ok(Self { listener })
    }

    pub fn addr(&self) -> SocketAddr {
        self.listener.local_addr().expect("bound TCP socket")
    }

    pub async fn serve(self) {
        info!(addr = %self.addr(), "metrics and health endpoints listening");
        loop {
            match self.listener.accept().await {
                Ok((stream, _)) => {
                    tokio::spawn(async move {
                        let answered =
                            tokio::time::timeout(Duration::from_secs(5), respond(stream));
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

async fn respond(mut stream: TcpStream) -> Result<()> {
    let mut buf = Vec::with_capacity(512);
    while !buf.windows(4).any(|w| w == b"\r\n\r\n") {
        if buf.len() > MAX_REQUEST_HEAD || stream.read_buf(&mut buf).await? == 0 {
            return Ok(());
        }
    }
    let head = String::from_utf8_lossy(&buf);
    let mut words = head.split_whitespace();
    let (method, path) = (
        words.next().unwrap_or_default(),
        words.next().unwrap_or_default(),
    );
    let path = path.split('?').next().unwrap_or_default();

    let (status, content_type, body) = match (method, path) {
        ("GET", "/metrics") => ("200 OK", "text/plain; version=0.0.4", METRICS.render()),
        ("GET", "/healthz") => ("200 OK", "text/plain", "ok\n".to_owned()),
        ("GET", "/readyz") if METRICS.is_ready() => ("200 OK", "text/plain", "ready\n".to_owned()),
        ("GET", "/readyz") => (
            "503 Service Unavailable",
            "text/plain",
            "starting\n".to_owned(),
        ),
        _ => ("404 Not Found", "text/plain", "not found\n".to_owned()),
    };
    let response = format!(
        "HTTP/1.1 {status}\r\ncontent-type: {content_type}\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
        body.len()
    );
    stream.write_all(response.as_bytes()).await?;
    stream.shutdown().await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    async fn get(addr: SocketAddr, path: &str) -> String {
        let mut s = TcpStream::connect(addr).await.unwrap();
        s.write_all(format!("GET {path} HTTP/1.1\r\nHost: x\r\n\r\n").as_bytes())
            .await
            .unwrap();
        let mut out = String::new();
        s.read_to_string(&mut out).await.unwrap();
        out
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

        METRICS.set_ready();
        assert!(get(addr, "/readyz").await.starts_with("HTTP/1.1 200"));
    }
}
