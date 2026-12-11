use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result, bail};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Semaphore;
use tracing::{debug, info};

use crate::config::ForwarderConfig;
use crate::metrics::{METRICS, Protocol};
use crate::proxy::Proxy;
use crate::routes::RouteTable;
use crate::sniff::{self, MAX_SNIFF, Sniffed};

pub struct Forwarder {
    https: TcpListener,
    http: TcpListener,
    proxy: Arc<Proxy>,
    shared: Shared,
    health_interval: Duration,
}

struct Shared {
    routes: Arc<RouteTable>,
    proxy: Arc<Proxy>,
    permits: Semaphore,
    handshake_timeout: Duration,
    tls_port: u16,
    http_port: u16,
}

impl Forwarder {
    pub async fn bind(
        cfg: &ForwarderConfig,
        routes: Arc<RouteTable>,
        proxy: Arc<Proxy>,
    ) -> Result<Self> {
        let https = TcpListener::bind(cfg.https_listen)
            .await
            .with_context(|| format!("cannot listen on TCP {}", cfg.https_listen))?;
        let http = TcpListener::bind(cfg.http_listen)
            .await
            .with_context(|| format!("cannot listen on TCP {}", cfg.http_listen))?;
        Ok(Self {
            https,
            http,
            proxy: proxy.clone(),
            shared: Shared {
                routes,
                proxy,
                permits: Semaphore::new(cfg.max_connections.max(1)),
                handshake_timeout: Duration::from_millis(cfg.handshake_timeout_ms),
                tls_port: 443,
                http_port: 80,
            },
            health_interval: Duration::from_secs(cfg.health_interval_secs.max(1)),
        })
    }

    pub fn https_addr(&self) -> SocketAddr {
        self.https.local_addr().expect("bound TCP socket")
    }

    pub fn http_addr(&self) -> SocketAddr {
        self.http.local_addr().expect("bound TCP socket")
    }

    pub fn proxy(&self) -> &Proxy {
        &self.proxy
    }

    pub async fn serve(self) {
        info!(https = %self.https_addr(), http = %self.http_addr(), "forwarder listening");
        let shared = Arc::new(self.shared);
        let proxy = self.proxy;
        tokio::join!(
            accept(self.https, Protocol::Tls, shared.clone()),
            accept(self.http, Protocol::Http, shared),
            proxy.watch(self.health_interval),
        );
    }
}

async fn accept(listener: TcpListener, protocol: Protocol, shared: Arc<Shared>) {
    loop {
        match listener.accept().await {
            Ok((client, _)) => {
                let shared = shared.clone();
                tokio::spawn(async move {
                    let Ok(_permit) = shared.permits.try_acquire() else {
                        return;
                    };
                    if let Err(e) = forward(client, protocol, &shared).await {
                        debug!(?protocol, error = %e, "connection not forwarded");
                    }
                });
            }
            Err(e) => debug!(error = %e, "TCP accept error"),
        }
    }
}

async fn forward(mut client: TcpStream, protocol: Protocol, shared: &Shared) -> Result<()> {
    let (mut upstream, head, early) = match open_tunnel(&mut client, protocol, shared).await {
        Ok(tunnel) => tunnel,
        Err(e) => {
            METRICS.forward_rejected();
            return Err(e);
        }
    };
    METRICS.forward_started(protocol);
    let copied = async {
        upstream.write_all(&head).await?;
        client.write_all(&early).await?;
        tokio::io::copy_bidirectional(&mut client, &mut upstream).await
    }
    .await;
    let (to_server, to_client) = copied.as_ref().map_or((0, 0), |&counts| counts);
    METRICS.forward_ended(
        to_server + head.len() as u64,
        to_client + early.len() as u64,
    );
    copied?;
    Ok(())
}

/// Reads the destination and opens the tunnel; returns it with the bytes read from each side.
async fn open_tunnel(
    client: &mut TcpStream,
    protocol: Protocol,
    shared: &Shared,
) -> Result<(TcpStream, Vec<u8>, Vec<u8>)> {
    client.set_nodelay(true)?;
    let (name, head) = tokio::time::timeout(shared.handshake_timeout, sniff(client, protocol))
        .await
        .context("client too slow")??;
    let ips = shared.routes.get(&name).context("domain is not rerouted")?;
    let port = match protocol {
        Protocol::Tls => shared.tls_port,
        Protocol::Http => shared.http_port,
    };
    let (upstream, early) = connect_any(&shared.proxy, &ips, port).await?;
    Ok((upstream, head, early))
}

/// Reads until the destination name is known; returns it with every byte read so far.
async fn sniff(client: &mut TcpStream, protocol: Protocol) -> Result<(String, Vec<u8>)> {
    let mut buf = Vec::with_capacity(2048);
    loop {
        if client.read_buf(&mut buf).await? == 0 {
            bail!("client closed before naming a destination");
        }
        let sniffed = match protocol {
            Protocol::Tls => sniff::sniff_tls(&buf),
            Protocol::Http => sniff::sniff_http(&buf),
        };
        match sniffed {
            Sniffed::Name(name) => return Ok((name, buf)),
            Sniffed::NeedMore if buf.len() < MAX_SNIFF => {}
            _ => bail!("no destination name found"),
        }
    }
}

async fn connect_any(proxy: &Proxy, ips: &[Ipv4Addr], port: u16) -> Result<(TcpStream, Vec<u8>)> {
    let mut last = None;
    for &ip in ips {
        match proxy.connect(SocketAddr::from((ip, port))).await {
            Ok(tunnel) => return Ok(tunnel),
            Err(e) => last = Some(e),
        }
    }
    Err(last.unwrap_or_else(|| anyhow::anyhow!("no address to connect to")))
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::Ordering;

    use super::*;
    use crate::proxy::testutil::fake_proxy;
    use crate::sniff::testutil::client_hello;

    /// Server that reads the first `expect` bytes, answers them back prefixed with "seen:".
    async fn backend(expect: usize) -> SocketAddr {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            loop {
                let (mut s, _) = listener.accept().await.unwrap();
                tokio::spawn(async move {
                    let mut buf = vec![0u8; expect];
                    s.read_exact(&mut buf).await.unwrap();
                    s.write_all(b"seen:").await.unwrap();
                    s.write_all(&buf).await.unwrap();
                });
            }
        });
        addr
    }

    async fn forwarder(
        backend_port: u16,
    ) -> (
        SocketAddr,
        SocketAddr,
        Arc<RouteTable>,
        Arc<std::sync::atomic::AtomicUsize>,
    ) {
        let (proxy_addr, tunnels) = fake_proxy(None).await;
        let proxy = Arc::new(Proxy::new(
            &proxy_addr.to_string(),
            None,
            Duration::from_secs(2),
            "127.0.0.1:1".parse().unwrap(),
        ));
        let routes = Arc::new(RouteTable::new(Duration::from_secs(60)));
        let cfg = ForwarderConfig {
            https_listen: "127.0.0.1:0".parse().unwrap(),
            http_listen: "127.0.0.1:0".parse().unwrap(),
            handshake_timeout_ms: 500,
            ..Default::default()
        };
        let mut f = Forwarder::bind(&cfg, routes.clone(), proxy).await.unwrap();
        f.shared.tls_port = backend_port;
        f.shared.http_port = backend_port;
        let addrs = (f.https_addr(), f.http_addr());
        tokio::spawn(f.serve());
        (addrs.0, addrs.1, routes, tunnels)
    }

    async fn roundtrip(addr: SocketAddr, payload: &[u8]) -> Vec<u8> {
        let mut s = TcpStream::connect(addr).await.unwrap();
        // Two writes, so the forwarder has to read the head in several pieces.
        let (a, b) = payload.split_at(payload.len() / 2);
        let _ = s.write_all(a).await;
        tokio::time::sleep(Duration::from_millis(20)).await;
        let _ = s.write_all(b).await;
        let mut out = Vec::new();
        let _ = tokio::time::timeout(Duration::from_secs(2), s.read_to_end(&mut out)).await;
        out
    }

    #[tokio::test]
    async fn forwards_tls_to_the_routed_ip() {
        let hello = client_hello("www.example.test");
        let backend = backend(hello.len()).await;
        let (https, _, routes, tunnels) = forwarder(backend.port()).await;
        routes.insert(
            "www.example.test",
            &[Ipv4Addr::new(127, 0, 0, 3), Ipv4Addr::LOCALHOST],
        );

        let out = roundtrip(https, &hello).await;
        assert_eq!(out, [b"seen:".as_slice(), &hello].concat());
        assert_eq!(
            tunnels.load(Ordering::SeqCst),
            1,
            "127.0.0.3 failed, 127.0.0.1 worked"
        );
    }

    #[tokio::test]
    async fn forwards_http_by_host_header() {
        let req = b"GET / HTTP/1.1\r\nHost: www.example.test\r\n\r\n";
        let backend = backend(req.len()).await;
        let (_, http, routes, _) = forwarder(backend.port()).await;
        routes.insert("www.example.test", &[Ipv4Addr::LOCALHOST]);

        let out = roundtrip(http, req).await;
        assert_eq!(out, [b"seen:".as_slice(), req].concat());
    }

    #[tokio::test]
    async fn refuses_domains_that_are_not_rerouted() {
        let hello = client_hello("other.example.test");
        let backend = backend(hello.len()).await;
        let (https, _, routes, tunnels) = forwarder(backend.port()).await;
        routes.insert("www.example.test", &[Ipv4Addr::LOCALHOST]);

        assert!(roundtrip(https, &hello).await.is_empty());
        assert!(roundtrip(https, b"not tls at all").await.is_empty());
        assert_eq!(tunnels.load(Ordering::SeqCst), 0);
    }
}
