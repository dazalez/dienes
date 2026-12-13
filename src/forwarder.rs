use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::task::{Context as TaskContext, Poll, ready};
use std::time::Duration;

use anyhow::{Context, Result, anyhow, bail};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Semaphore;
use tokio::task::JoinSet;
use tracing::{debug, info};

use crate::config::ForwarderConfig;
use crate::metrics::{METRICS, Protocol};
use crate::proxy::Proxy;
use crate::routes::RouteTable;
use crate::sniff::{self, MAX_SNIFF, Sniffed};
use crate::stats::Stats;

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
    stats: Option<Arc<Stats>>,
}

/// Why a connection was closed without a tunnel.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Reject {
    Busy,
    Handshake,
    NotRerouted,
    Proxy,
}

impl Reject {
    fn name(self) -> &'static str {
        match self {
            Self::Busy => "busy",
            Self::Handshake => "handshake",
            Self::NotRerouted => "not_rerouted",
            Self::Proxy => "proxy",
        }
    }
}

struct Rejected {
    reason: Reject,
    name: Option<String>,
    error: anyhow::Error,
}

struct Tunnel {
    upstream: TcpStream,
    /// Bytes already read from the client and from the proxy.
    head: Vec<u8>,
    early: Vec<u8>,
    name: String,
    target: SocketAddr,
}

impl Forwarder {
    pub async fn bind(
        cfg: &ForwarderConfig,
        routes: Arc<RouteTable>,
        proxy: Arc<Proxy>,
        health_interval: Duration,
    ) -> Result<Self> {
        let https = TcpListener::bind(cfg.listen_https)
            .await
            .with_context(|| format!("cannot listen on TCP {}", cfg.listen_https))?;
        let http = TcpListener::bind(cfg.listen_http)
            .await
            .with_context(|| format!("cannot listen on TCP {}", cfg.listen_http))?;
        Ok(Self {
            https,
            http,
            proxy: proxy.clone(),
            shared: Shared {
                routes,
                proxy,
                permits: Semaphore::new(cfg.max_connections.max(1)),
                handshake_timeout: cfg.handshake_timeout,
                tls_port: 443,
                http_port: 80,
                stats: None,
            },
            health_interval: health_interval.max(Duration::from_secs(1)),
        })
    }

    /// Logs every connection in `stats`.
    pub fn with_stats(mut self, stats: Arc<Stats>) -> Self {
        self.shared.stats = Some(stats);
        self
    }

    pub fn https_addr(&self) -> SocketAddr {
        self.https.local_addr().expect("bound TCP socket")
    }

    pub fn http_addr(&self) -> SocketAddr {
        self.http.local_addr().expect("bound TCP socket")
    }

    pub fn proxy(&self) -> &Arc<Proxy> {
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
    // Dropped with the forwarder when a configuration is applied, which cuts every tunnel.
    let mut connections = JoinSet::new();
    loop {
        let accepted = tokio::select! {
            accepted = listener.accept() => accepted,
            Some(_) = connections.join_next() => continue,
        };
        match accepted {
            Ok((client, peer)) => {
                let shared = shared.clone();
                connections.spawn(async move {
                    let Ok(_permit) = shared.permits.try_acquire() else {
                        shared.rejected(peer.ip(), protocol, None, Reject::Busy);
                        return;
                    };
                    if let Err(e) = forward(client, peer.ip(), protocol, &shared).await {
                        debug!(?protocol, error = %e, "connection not forwarded");
                    }
                });
            }
            Err(e) => debug!(error = %e, "TCP accept error"),
        }
    }
}

impl Shared {
    fn rejected(&self, client: IpAddr, protocol: Protocol, name: Option<String>, reason: Reject) {
        METRICS.forward_rejected();
        if let Some(stats) = &self.stats {
            stats.connection_rejected(client, protocol, name, reason.name());
        }
    }
}

async fn forward(
    mut client: TcpStream,
    peer: IpAddr,
    protocol: Protocol,
    shared: &Shared,
) -> Result<()> {
    let Tunnel {
        upstream,
        head,
        early,
        name,
        target,
    } = match open_tunnel(&mut client, protocol, shared).await {
        Ok(tunnel) => tunnel,
        Err(rejected) => {
            shared.rejected(peer, protocol, rejected.name, rejected.reason);
            return Err(rejected.error);
        }
    };
    METRICS.forward_started(protocol);
    let open = OpenTunnel {
        carried: Arc::default(),
        logged: shared.stats.clone().map(|stats| {
            let id = stats.connection_opened(peer, protocol, &name, target);
            (stats, id)
        }),
    };
    open.carried.add(Direction::ToServer, head.len() as u64);
    open.carried.add(Direction::ToClient, early.len() as u64);
    let mut client = Counted::new(client, Direction::ToServer, open.carried.clone());
    let mut upstream = Counted::new(upstream, Direction::ToClient, open.carried.clone());
    upstream.write_all(&head).await?;
    client.write_all(&early).await?;
    tokio::io::copy_bidirectional(&mut client, &mut upstream).await?;
    Ok(())
}

/// A tunnel counts as open until this is dropped: when it ends, or when its task is aborted.
struct OpenTunnel {
    carried: Arc<Carried>,
    logged: Option<(Arc<Stats>, u64)>,
}

impl Drop for OpenTunnel {
    fn drop(&mut self) {
        METRICS.forward_ended();
        if let Some((stats, id)) = &self.logged {
            let carried = &self.carried;
            stats.connection_closed(
                *id,
                carried.to_server.load(Relaxed),
                carried.to_client.load(Relaxed),
            );
        }
    }
}

#[derive(Clone, Copy)]
enum Direction {
    ToServer,
    ToClient,
}

#[derive(Default)]
struct Carried {
    to_server: AtomicU64,
    to_client: AtomicU64,
}

impl Carried {
    fn add(&self, direction: Direction, n: u64) {
        match direction {
            Direction::ToServer => {
                self.to_server.fetch_add(n, Relaxed);
                METRICS.forwarded_bytes(n, 0);
            }
            Direction::ToClient => {
                self.to_client.fetch_add(n, Relaxed);
                METRICS.forwarded_bytes(0, n);
            }
        }
    }
}

/// Counts what is read from `inner` as it flows: a long tunnel shows up while it is open, and
/// one that ends in an error (a reset is common) still counts what it carried.
struct Counted<S> {
    inner: S,
    direction: Direction,
    carried: Arc<Carried>,
}

impl<S> Counted<S> {
    fn new(inner: S, direction: Direction, carried: Arc<Carried>) -> Self {
        Self {
            inner,
            direction,
            carried,
        }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for Counted<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let before = buf.filled().len();
        ready!(Pin::new(&mut self.inner).poll_read(cx, buf))?;
        let n = (buf.filled().len() - before) as u64;
        self.carried.add(self.direction, n);
        Poll::Ready(Ok(()))
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for Counted<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

/// Reads the destination and opens the tunnel.
async fn open_tunnel(
    client: &mut TcpStream,
    protocol: Protocol,
    shared: &Shared,
) -> Result<Tunnel, Rejected> {
    let rejected = |reason, name: Option<&str>, error| Rejected {
        reason,
        name: name.map(str::to_owned),
        error,
    };
    let sniffed = async {
        client.set_nodelay(true)?;
        match tokio::time::timeout(shared.handshake_timeout, sniff(client, protocol)).await {
            Ok(sniffed) => sniffed,
            Err(_) => bail!("client too slow"),
        }
    };
    let (name, head) = sniffed
        .await
        .map_err(|e| rejected(Reject::Handshake, None, e))?;
    let Some(ips) = shared.routes.get(&name) else {
        let e = anyhow!("domain is not rerouted");
        return Err(rejected(Reject::NotRerouted, Some(&name), e));
    };
    let port = match protocol {
        Protocol::Tls => shared.tls_port,
        Protocol::Http => shared.http_port,
    };
    let (upstream, early, target) = connect_any(&shared.proxy, &ips, port)
        .await
        .map_err(|e| rejected(Reject::Proxy, Some(&name), e))?;
    Ok(Tunnel {
        upstream,
        head,
        early,
        name,
        target,
    })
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

async fn connect_any(
    proxy: &Proxy,
    ips: &[Ipv4Addr],
    port: u16,
) -> Result<(TcpStream, Vec<u8>, SocketAddr)> {
    let mut last = None;
    for &ip in ips {
        let target = SocketAddr::from((ip, port));
        match proxy.connect(target).await {
            Ok((stream, early)) => return Ok((stream, early, target)),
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

    #[tokio::test]
    async fn counts_bytes_as_they_are_read_even_if_the_stream_then_fails() {
        let failing = (&b"hello"[..]).chain(Failing);
        let carried = Arc::new(Carried::default());
        let mut counted = Counted::new(failing, Direction::ToClient, carried.clone());
        let mut out = Vec::new();
        assert!(counted.read_to_end(&mut out).await.is_err());
        assert_eq!(carried.to_client.load(Relaxed), 5);
    }

    struct Failing;

    impl AsyncRead for Failing {
        fn poll_read(
            self: Pin<&mut Self>,
            _: &mut TaskContext<'_>,
            _: &mut ReadBuf<'_>,
        ) -> Poll<std::io::Result<()>> {
            Poll::Ready(Err(std::io::ErrorKind::ConnectionReset.into()))
        }
    }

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
        Arc<Stats>,
        tokio::task::JoinHandle<()>,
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
            listen_https: "127.0.0.1:0".parse().unwrap(),
            listen_http: "127.0.0.1:0".parse().unwrap(),
            handshake_timeout: Duration::from_millis(500),
            ..Default::default()
        };
        let stats = Arc::new(Stats::new(Vec::new(), 0, 10));
        let mut f = Forwarder::bind(&cfg, routes.clone(), proxy, Duration::from_secs(30))
            .await
            .unwrap()
            .with_stats(stats.clone());
        f.shared.tls_port = backend_port;
        f.shared.http_port = backend_port;
        let addrs = (f.https_addr(), f.http_addr());
        let serving = tokio::spawn(f.serve());
        (addrs.0, addrs.1, routes, tunnels, stats, serving)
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
        let (https, _, routes, tunnels, stats, _) = forwarder(backend.port()).await;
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
        // The tunnel is logged once both sides have closed.
        for _ in 0..50 {
            if !stats.connections().recent.is_empty() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        let logged = &stats.connections().recent[0];
        assert_eq!(logged.name.as_deref(), Some("www.example.test"));
        assert_eq!(logged.target.unwrap().ip(), Ipv4Addr::LOCALHOST);
        assert_eq!(logged.state, "closed");
    }

    #[tokio::test]
    async fn forwards_http_by_host_header() {
        let req = b"GET / HTTP/1.1\r\nHost: www.example.test\r\n\r\n";
        let backend = backend(req.len()).await;
        let (_, http, routes, ..) = forwarder(backend.port()).await;
        routes.insert("www.example.test", &[Ipv4Addr::LOCALHOST]);

        let out = roundtrip(http, req).await;
        assert_eq!(out, [b"seen:".as_slice(), req].concat());
    }

    #[tokio::test]
    async fn stopping_the_forwarder_cuts_open_tunnels() {
        let held = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let backend = held.local_addr().unwrap();
        tokio::spawn(async move {
            let _connection = held.accept().await.unwrap();
            std::future::pending::<()>().await;
        });
        let (https, _, routes, _, stats, serving) = forwarder(backend.port()).await;
        routes.insert("www.example.test", &[Ipv4Addr::LOCALHOST]);
        let mut client = TcpStream::connect(https).await.unwrap();
        client
            .write_all(&client_hello("www.example.test"))
            .await
            .unwrap();
        for _ in 0..50 {
            if !stats.connections().active.is_empty() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert_eq!(stats.connections().active.len(), 1);

        serving.abort();
        let mut buf = [0u8; 1];
        let read = tokio::time::timeout(Duration::from_secs(2), client.read(&mut buf))
            .await
            .expect("the tunnel was not cut");
        assert!(matches!(read, Ok(0) | Err(_)));
        let connections = stats.connections();
        assert!(connections.active.is_empty());
        assert_eq!(connections.recent[0].state, "closed");
    }

    #[tokio::test]
    async fn refuses_domains_that_are_not_rerouted() {
        let hello = client_hello("other.example.test");
        let backend = backend(hello.len()).await;
        let (https, _, routes, tunnels, stats, _) = forwarder(backend.port()).await;
        routes.insert("www.example.test", &[Ipv4Addr::LOCALHOST]);

        assert!(roundtrip(https, &hello).await.is_empty());
        assert!(roundtrip(https, b"not tls at all").await.is_empty());
        assert_eq!(tunnels.load(Ordering::SeqCst), 0);
        let reasons: Vec<_> = stats
            .connections()
            .recent
            .iter()
            .map(|c| (c.name.clone(), c.reason))
            .collect();
        assert_eq!(
            reasons,
            [
                (None, Some("handshake")),
                (Some("other.example.test".into()), Some("not_rerouted"))
            ]
        );
    }
}
