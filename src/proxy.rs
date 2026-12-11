use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use anyhow::{Context, Result, anyhow, bail};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tracing::{info, warn};

use crate::config::ForwarderConfig;
use crate::metrics::METRICS;

const MAX_RESPONSE_HEAD: usize = 8 * 1024;

pub struct Proxy {
    addr: String,
    authorization: Option<String>,
    timeout: Duration,
    health_target: SocketAddr,
    healthy: AtomicBool,
    checked: AtomicBool,
}

impl Proxy {
    pub fn new(
        addr: &str,
        credentials: Option<(&str, &str)>,
        timeout: Duration,
        health_target: SocketAddr,
    ) -> Self {
        Self {
            addr: addr
                .trim_start_matches("http://")
                .trim_end_matches('/')
                .to_owned(),
            authorization: credentials.map(|(user, pass)| {
                format!("Basic {}", base64(format!("{user}:{pass}").as_bytes()))
            }),
            timeout,
            health_target,
            healthy: AtomicBool::new(false),
            checked: AtomicBool::new(false),
        }
    }

    pub fn from_config(cfg: &ForwarderConfig) -> Result<Self> {
        let addr = cfg
            .proxy
            .as_deref()
            .context("[forwarder] proxy is required when [reroute] redirect_ip is set")?;
        let user = std::env::var("DIENES_PROXY_USERNAME").ok();
        let pass = std::env::var("DIENES_PROXY_PASSWORD").unwrap_or_default();
        Ok(Self::new(
            addr,
            user.as_deref().map(|u| (u, pass.as_str())),
            Duration::from_millis(cfg.connect_timeout_ms),
            cfg.health_target,
        ))
    }

    pub fn addr(&self) -> &str {
        &self.addr
    }

    /// Whether a health check has finished yet.
    pub fn checked(&self) -> bool {
        self.checked.load(Ordering::Relaxed)
    }

    pub fn is_healthy(&self) -> bool {
        self.healthy.load(Ordering::Relaxed)
    }

    #[cfg(test)]
    pub fn set_healthy(&self, healthy: bool) {
        self.healthy.store(healthy, Ordering::Relaxed);
    }

    /// Opens a tunnel to `target`. Also returns any bytes the proxy sent past its response head,
    /// which already belong to the tunnelled stream.
    pub async fn connect(&self, target: SocketAddr) -> Result<(TcpStream, Vec<u8>)> {
        tokio::time::timeout(self.timeout, self.handshake(target))
            .await
            .map_err(|_| anyhow!("proxy timed out"))?
    }

    async fn handshake(&self, target: SocketAddr) -> Result<(TcpStream, Vec<u8>)> {
        let mut stream = TcpStream::connect(&self.addr)
            .await
            .with_context(|| format!("cannot reach proxy {}", self.addr))?;
        stream.set_nodelay(true)?;
        let mut request = format!("CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n");
        if let Some(auth) = &self.authorization {
            request.push_str(&format!("Proxy-Authorization: {auth}\r\n"));
        }
        request.push_str("\r\n");
        stream.write_all(request.as_bytes()).await?;

        let mut buf = Vec::with_capacity(512);
        let head_end = loop {
            if let Some(end) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                break end + 4;
            }
            if buf.len() > MAX_RESPONSE_HEAD || stream.read_buf(&mut buf).await? == 0 {
                bail!("proxy closed or sent an oversized response");
            }
        };
        let status = std::str::from_utf8(&buf[..head_end])
            .ok()
            .and_then(|head| head.split_whitespace().nth(1))
            .unwrap_or_default();
        if !status.starts_with('2') {
            bail!("proxy refused CONNECT with status {status:?}");
        }
        Ok((stream, buf.split_off(head_end)))
    }

    pub async fn check(&self) -> bool {
        let result = self.connect(self.health_target).await;
        let healthy = result.is_ok();
        METRICS.set_proxy_healthy(healthy);
        let first = !self.checked.swap(true, Ordering::Relaxed);
        let changed = self.healthy.swap(healthy, Ordering::Relaxed) != healthy;
        if first || changed {
            match result {
                Ok(_) => info!(proxy = %self.addr, "proxy healthy: rerouting active"),
                Err(e) => {
                    warn!(proxy = %self.addr, error = %e, "proxy unhealthy: rerouting paused")
                }
            }
        }
        healthy
    }

    pub async fn watch(&self, interval: Duration) {
        loop {
            tokio::time::sleep(interval).await;
            self.check().await;
        }
    }
}

fn base64(input: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b = [
            chunk[0],
            *chunk.get(1).unwrap_or(&0),
            *chunk.get(2).unwrap_or(&0),
        ];
        let n = u32::from_be_bytes([0, b[0], b[1], b[2]]);
        for i in 0..4 {
            if i <= chunk.len() {
                out.push(ALPHABET[(n >> (18 - 6 * i) & 0x3F) as usize] as char);
            } else {
                out.push('=');
            }
        }
    }
    out
}

#[cfg(test)]
pub(crate) mod testutil {
    use std::sync::Arc;
    use std::sync::atomic::AtomicUsize;

    use tokio::net::TcpListener;

    use super::*;

    /// Minimal CONNECT proxy that tunnels to the requested target. Counts tunnels opened and,
    /// if `auth` is set, answers 407 to requests without that exact `Proxy-Authorization`.
    pub async fn fake_proxy(auth: Option<String>) -> (SocketAddr, Arc<AtomicUsize>) {
        fake_proxy_with(auth, None).await
    }

    /// Like `fake_proxy`, but every tunnel goes to `exit` when set: a VPN exit that can reach
    /// what the local network cannot.
    pub async fn fake_proxy_with(
        auth: Option<String>,
        exit: Option<SocketAddr>,
    ) -> (SocketAddr, Arc<AtomicUsize>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let tunnels = Arc::new(AtomicUsize::new(0));
        let counter = tunnels.clone();
        tokio::spawn(async move {
            loop {
                let (mut client, _) = listener.accept().await.unwrap();
                let (auth, counter) = (auth.clone(), counter.clone());
                tokio::spawn(async move {
                    let mut buf = Vec::new();
                    while !buf.windows(4).any(|w| w == b"\r\n\r\n") {
                        if client.read_buf(&mut buf).await.unwrap_or(0) == 0 {
                            return;
                        }
                    }
                    let head = String::from_utf8_lossy(&buf).into_owned();
                    let requested = head.split_whitespace().nth(1).unwrap().to_owned();
                    let target = exit.map_or(requested, |e| e.to_string());
                    if let Some(auth) = auth
                        && !head.contains(&format!("Proxy-Authorization: {auth}\r\n"))
                    {
                        let _ = client.write_all(b"HTTP/1.1 407 Auth\r\n\r\n").await;
                        return;
                    }
                    let Ok(mut upstream) = TcpStream::connect(&target).await else {
                        let _ = client.write_all(b"HTTP/1.1 502 Bad Gateway\r\n\r\n").await;
                        return;
                    };
                    counter.fetch_add(1, Ordering::SeqCst);
                    client
                        .write_all(b"HTTP/1.1 200 Connection established\r\n\r\n")
                        .await
                        .unwrap();
                    let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
                });
            }
        });
        (addr, tunnels)
    }
}

#[cfg(test)]
mod tests {
    use tokio::net::TcpListener;

    use super::testutil::fake_proxy;
    use super::*;

    #[test]
    fn base64_matches_rfc4648_vectors() {
        let cases = [
            ("", ""),
            ("f", "Zg=="),
            ("fo", "Zm8="),
            ("foo", "Zm9v"),
            ("foob", "Zm9vYg=="),
            ("fooba", "Zm9vYmE="),
            ("foobar", "Zm9vYmFy"),
        ];
        for (input, expected) in cases {
            assert_eq!(base64(input.as_bytes()), expected);
        }
    }

    async fn echo_server() -> SocketAddr {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            loop {
                let (mut s, _) = listener.accept().await.unwrap();
                tokio::spawn(async move {
                    let (mut r, mut w) = s.split();
                    let _ = tokio::io::copy(&mut r, &mut w).await;
                });
            }
        });
        addr
    }

    #[tokio::test]
    async fn tunnels_with_credentials() {
        let auth = format!("Basic {}", base64(b"user:secret"));
        let (proxy_addr, tunnels) = fake_proxy(Some(auth)).await;
        let target = echo_server().await;
        let proxy = Proxy::new(
            &format!("http://{proxy_addr}/"),
            Some(("user", "secret")),
            Duration::from_secs(2),
            target,
        );
        let (mut stream, rest) = proxy.connect(target).await.unwrap();
        assert!(rest.is_empty());
        stream.write_all(b"ping").await.unwrap();
        let mut buf = [0u8; 4];
        stream.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"ping");
        assert_eq!(tunnels.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn refused_connect_is_an_error() {
        let (proxy_addr, _) = fake_proxy(Some("Basic other".into())).await;
        let target = echo_server().await;
        let proxy = Proxy::new(
            &proxy_addr.to_string(),
            None,
            Duration::from_secs(2),
            target,
        );
        let err = proxy.connect(target).await.unwrap_err();
        assert!(err.to_string().contains("407"), "{err}");
    }

    #[tokio::test]
    async fn health_follows_the_proxy() {
        let (proxy_addr, _) = fake_proxy(None).await;
        let target = echo_server().await;
        let proxy = Proxy::new(
            &proxy_addr.to_string(),
            None,
            Duration::from_secs(2),
            target,
        );
        assert!(!proxy.is_healthy());
        assert!(proxy.check().await);

        let closed = TcpListener::bind("127.0.0.1:0")
            .await
            .unwrap()
            .local_addr()
            .unwrap();
        let dead = Proxy::new(&closed.to_string(), None, Duration::from_secs(2), target);
        assert!(!dead.check().await);
    }
}
