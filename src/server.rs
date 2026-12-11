use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result, bail};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::task::JoinSet;
use tracing::{debug, info};

use crate::admin::Admin;
use crate::config::ServerConfig;
use crate::feed::Feed;
use crate::forwarder::Forwarder;
use crate::resolver::{Fast, Resolver, Transport};

/// Queries are far smaller; this leaves room for any EDNS options.
const UDP_BUF: usize = 4096;

pub struct Server {
    udp: Arc<UdpSocket>,
    tcp: TcpListener,
    resolver: Arc<Resolver>,
    forwarder: Option<Forwarder>,
    feed: Option<Arc<Feed>>,
    admin: Option<Admin>,
    udp_workers: usize,
    tcp_idle: Duration,
}

impl Server {
    pub async fn bind(
        cfg: &ServerConfig,
        resolver: Arc<Resolver>,
        forwarder: Option<Forwarder>,
        feed: Option<Arc<Feed>>,
        admin: Option<Admin>,
    ) -> Result<Self> {
        let udp = UdpSocket::bind(cfg.listen)
            .await
            .with_context(|| format!("cannot listen on UDP {}", cfg.listen))?;
        let tcp = TcpListener::bind(cfg.listen)
            .await
            .with_context(|| format!("cannot listen on TCP {}", cfg.listen))?;
        Ok(Self {
            udp: Arc::new(udp),
            tcp,
            resolver,
            forwarder,
            feed,
            admin,
            udp_workers: cfg.udp_workers.max(1),
            tcp_idle: Duration::from_millis(cfg.tcp_idle_timeout_ms),
        })
    }

    pub fn udp_addr(&self) -> SocketAddr {
        self.udp.local_addr().expect("bound UDP socket")
    }

    pub fn tcp_addr(&self) -> SocketAddr {
        self.tcp.local_addr().expect("bound TCP socket")
    }

    pub fn admin_addr(&self) -> Option<SocketAddr> {
        self.admin.as_ref().map(Admin::addr)
    }

    /// `(https, http)` addresses of the forwarder, when rerouting is enabled.
    pub fn forwarder_addrs(&self) -> Option<(SocketAddr, SocketAddr)> {
        self.forwarder
            .as_ref()
            .map(|f| (f.https_addr(), f.http_addr()))
    }

    /// Opens the upstream connections so the first query does not pay for the handshake, and
    /// checks the proxy and fetches the block feed so rerouting can start right away.
    pub async fn warm_up(&self) {
        self.warm_up_task().await;
    }

    /// `warm_up`, owning what it needs, to run while serving.
    pub fn warm_up_task(&self) -> impl Future<Output = ()> + Send + 'static {
        let resolver = self.resolver.clone();
        let proxy = self.forwarder.as_ref().map(|f| f.proxy().clone());
        let feed = self.feed.clone();
        async move {
            let proxy = async {
                if let Some(proxy) = proxy {
                    proxy.check().await;
                }
            };
            let feed = async {
                if let Some(feed) = feed {
                    feed.refresh_logged().await;
                }
            };
            tokio::join!(resolver.upstream().warm_up(), proxy, feed);
        }
    }

    pub async fn serve(self) -> Result<()> {
        self.serve_until(std::future::pending::<()>()).await
    }

    /// Serves until `stop` completes, then stops every task, so the sockets are released.
    pub async fn serve_until<T>(self, stop: impl Future<Output = T>) -> Result<T> {
        info!(udp = %self.udp_addr(), tcp = %self.tcp_addr(), "dienes listening");
        crate::metrics::METRICS.set_ready();
        let mut tasks = JoinSet::new();
        for _ in 0..self.udp_workers {
            tasks.spawn(udp_worker(self.udp.clone(), self.resolver.clone()));
        }
        tasks.spawn(tcp_acceptor(self.tcp, self.resolver, self.tcp_idle));
        if let Some(forwarder) = self.forwarder {
            tasks.spawn(forwarder.serve());
        }
        if let Some(feed) = self.feed {
            tasks.spawn(async move { feed.watch().await });
        }
        if let Some(admin) = self.admin {
            tasks.spawn(admin.serve());
        }
        let stopped = tokio::select! {
            res = tasks.join_next() => {
                if let Some(res) = res {
                    res.context("a server task failed")?;
                }
                bail!("a server task ended unexpectedly");
            }
            stopped = stop => stopped,
        };
        tasks.shutdown().await;
        Ok(stopped)
    }
}

async fn udp_worker(sock: Arc<UdpSocket>, resolver: Arc<Resolver>) {
    let mut buf = vec![0u8; UDP_BUF];
    loop {
        let (len, peer) = match sock.recv_from(&mut buf).await {
            Ok(v) => v,
            Err(e) => {
                debug!(error = %e, "UDP receive error");
                continue;
            }
        };
        let msg = &buf[..len];
        match resolver.try_fast(msg, Transport::Udp, peer.ip()) {
            Fast::Done(resp) => {
                let _ = sock.send_to(&resp, peer).await;
            }
            Fast::Drop => {}
            Fast::Slow => {
                let (sock, resolver, msg) = (sock.clone(), resolver.clone(), msg.to_vec());
                tokio::spawn(async move {
                    if let Some(resp) = resolver.handle(&msg, Transport::Udp, peer.ip()).await {
                        let _ = sock.send_to(&resp, peer).await;
                    }
                });
            }
        }
    }
}

async fn tcp_acceptor(listener: TcpListener, resolver: Arc<Resolver>, idle: Duration) {
    loop {
        match listener.accept().await {
            Ok((stream, peer)) => {
                tokio::spawn(tcp_connection(stream, peer.ip(), resolver.clone(), idle));
            }
            Err(e) => debug!(error = %e, "TCP accept error"),
        }
    }
}

/// Length-prefixed messages (RFC 1035 §4.2.2).
async fn tcp_connection(
    mut stream: TcpStream,
    client: IpAddr,
    resolver: Arc<Resolver>,
    idle: Duration,
) {
    let _ = stream.set_nodelay(true);
    loop {
        let mut len = [0u8; 2];
        if !matches!(
            tokio::time::timeout(idle, stream.read_exact(&mut len)).await,
            Ok(Ok(_))
        ) {
            return;
        }
        let mut msg = vec![0u8; u16::from_be_bytes(len) as usize];
        if !matches!(
            tokio::time::timeout(idle, stream.read_exact(&mut msg)).await,
            Ok(Ok(_))
        ) {
            return;
        }
        let Some(resp) = resolver.handle(&msg, Transport::Tcp, client).await else {
            return;
        };
        let Ok(resp_len) = u16::try_from(resp.len()) else {
            return;
        };
        let mut out = Vec::with_capacity(2 + resp.len());
        out.extend_from_slice(&resp_len.to_be_bytes());
        out.extend_from_slice(&resp);
        if stream.write_all(&out).await.is_err() {
            return;
        }
    }
}
