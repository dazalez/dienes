use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::task::JoinSet;
use tracing::{debug, info};

use crate::config::ServerConfig;
use crate::resolver::{Fast, Resolver, Transport};

/// Queries are far smaller; this leaves room for any EDNS options.
const UDP_BUF: usize = 4096;

pub struct Server {
    udp: Arc<UdpSocket>,
    tcp: TcpListener,
    resolver: Arc<Resolver>,
    udp_workers: usize,
    tcp_idle: Duration,
}

impl Server {
    pub async fn bind(cfg: &ServerConfig, resolver: Arc<Resolver>) -> Result<Self> {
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

    /// Opens the upstream connections so the first query does not pay for the handshake.
    pub async fn warm_up(&self) {
        self.resolver.upstream().warm_up().await;
    }

    pub async fn serve(self) -> Result<()> {
        info!(udp = %self.udp_addr(), tcp = %self.tcp_addr(), "dienes listening");
        let mut tasks = JoinSet::new();
        for _ in 0..self.udp_workers {
            tasks.spawn(udp_worker(self.udp.clone(), self.resolver.clone()));
        }
        tasks.spawn(tcp_acceptor(self.tcp, self.resolver, self.tcp_idle));
        // Tasks never finish unless they panic.
        if let Some(res) = tasks.join_next().await {
            res.context("a server task ended unexpectedly")?;
        }
        Ok(())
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
        match resolver.try_fast(msg, Transport::Udp) {
            Fast::Done(resp) => {
                let _ = sock.send_to(&resp, peer).await;
            }
            Fast::Drop => {}
            Fast::Slow => {
                let (sock, resolver, msg) = (sock.clone(), resolver.clone(), msg.to_vec());
                tokio::spawn(async move {
                    if let Some(resp) = resolver.handle(&msg, Transport::Udp).await {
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
            Ok((stream, _)) => {
                tokio::spawn(tcp_connection(stream, resolver.clone(), idle));
            }
            Err(e) => debug!(error = %e, "TCP accept error"),
        }
    }
}

/// Length-prefixed messages (RFC 1035 §4.2.2).
async fn tcp_connection(mut stream: TcpStream, resolver: Arc<Resolver>, idle: Duration) {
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
        let Some(resp) = resolver.handle(&msg, Transport::Tcp).await else {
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
