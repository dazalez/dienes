//! Tests marked `#[ignore]` need Internet access: `cargo test -- --ignored`.

use std::net::{Ipv4Addr, SocketAddr};
use std::time::{Duration, Instant};

use dienes::config::{CandidateRange, Config, SubstitutedRange};
use dienes::wire;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};

struct Running {
    udp: SocketAddr,
    tcp: SocketAddr,
    https: Option<SocketAddr>,
    admin: Option<SocketAddr>,
}

async fn start(warm: bool) -> (SocketAddr, SocketAddr) {
    let r = start_with(Config::default(), warm).await;
    (r.udp, r.tcp)
}

async fn start_with(mut cfg: Config, warm: bool) -> Running {
    cfg.server.listen = "127.0.0.1:0".parse().unwrap();
    cfg.metrics.listen = "127.0.0.1:0".parse().unwrap();
    let server = dienes::bind(&cfg).await.unwrap();
    if warm {
        server.warm_up().await;
    }
    let running = Running {
        udp: server.udp_addr(),
        tcp: server.tcp_addr(),
        https: server.forwarder_addrs().map(|(https, _)| https),
        admin: server.admin_addr(),
    };
    tokio::spawn(server.serve());
    running
}

/// CONNECT proxy with direct Internet access, standing in for a VPN exit.
async fn direct_proxy() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let (mut client, _) = listener.accept().await.unwrap();
            tokio::spawn(async move {
                let mut buf = Vec::new();
                while !buf.windows(4).any(|w| w == b"\r\n\r\n") {
                    if client.read_buf(&mut buf).await.unwrap_or(0) == 0 {
                        return;
                    }
                }
                let head = String::from_utf8_lossy(&buf).into_owned();
                let target = head.split_whitespace().nth(1).unwrap().to_owned();
                let Ok(mut upstream) = TcpStream::connect(&target).await else {
                    return;
                };
                let _ = client.write_all(b"HTTP/1.1 200 OK\r\n\r\n").await;
                let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
            });
        }
    });
    addr
}

/// Minimal TLS 1.3-style ClientHello carrying `sni`.
fn client_hello(sni: &str) -> Vec<u8> {
    let len16 = |n: usize| (n as u16).to_be_bytes();
    let name = sni.as_bytes();
    let mut ext = [0, 0].to_vec();
    ext.extend_from_slice(&len16(name.len() + 5));
    ext.extend_from_slice(&len16(name.len() + 3));
    ext.push(0);
    ext.extend_from_slice(&len16(name.len()));
    ext.extend_from_slice(name);
    let mut body = vec![3, 3];
    body.extend_from_slice(&[1; 32]);
    body.extend_from_slice(&[0, 0, 2, 0x13, 0x01, 1, 0]);
    body.extend_from_slice(&len16(ext.len()));
    body.extend_from_slice(&ext);
    let mut hs = vec![1];
    hs.extend_from_slice(&(body.len() as u32).to_be_bytes()[1..]);
    hs.extend_from_slice(&body);
    let mut record = vec![0x16, 3, 1];
    record.extend_from_slice(&len16(hs.len()));
    record.extend_from_slice(&hs);
    record
}

fn query(id: u16, name: &str, qtype: u16) -> Vec<u8> {
    let mut out = id.to_be_bytes().to_vec();
    out.extend_from_slice(&[0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0]);
    for label in name.split('.') {
        out.push(label.len() as u8);
        out.extend_from_slice(label.as_bytes());
    }
    out.extend_from_slice(&[0]);
    out.extend_from_slice(&qtype.to_be_bytes());
    out.extend_from_slice(&[0, 1]);
    out
}

async fn udp(addr: SocketAddr, msg: &[u8]) -> Vec<u8> {
    let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    sock.send_to(msg, addr).await.unwrap();
    let mut buf = vec![0u8; 4096];
    let n = tokio::time::timeout(Duration::from_secs(5), sock.recv(&mut buf))
        .await
        .expect("no UDP response")
        .unwrap();
    buf.truncate(n);
    buf
}

async fn tcp(addr: SocketAddr, msgs: &[Vec<u8>]) -> Vec<Vec<u8>> {
    let mut stream = TcpStream::connect(addr).await.unwrap();
    let mut out = Vec::new();
    for msg in msgs {
        stream
            .write_all(&(msg.len() as u16).to_be_bytes())
            .await
            .unwrap();
        stream.write_all(msg).await.unwrap();
        let mut len = [0u8; 2];
        stream.read_exact(&mut len).await.unwrap();
        let mut resp = vec![0u8; u16::from_be_bytes(len) as usize];
        stream.read_exact(&mut resp).await.unwrap();
        out.push(resp);
    }
    out
}

fn answers(resp: &[u8]) -> usize {
    u16::from_be_bytes([resp[6], resp[7]]) as usize
}

fn a_answers(resp: &[u8]) -> (Vec<Ipv4Addr>, Vec<u32>) {
    let info = wire::parse_response(resp).unwrap();
    let ttls = info
        .records
        .iter()
        .filter(|r| r.rtype == wire::TYPE_A)
        .map(|r| r.ttl)
        .collect();
    (wire::a_addresses(resp, &info), ttls)
}

const REDIRECT: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 53);

/// Every IP is a candidate; `probe_port`, the only port probed, decides whether they look reachable or blocked.
async fn reroute_config(probe_port: u16) -> Config {
    let mut cfg = Config::default();
    cfg.reroute.redirect_ip = Some(REDIRECT);
    cfg.reroute.candidate_ranges = vec!["0.0.0.0/0".into()];
    cfg.reroute.probe_ports = vec![probe_port];
    cfg.forwarder.proxy = Some(direct_proxy().await.to_string());
    cfg.forwarder.https_listen = "127.0.0.1:0".parse().unwrap();
    cfg.forwarder.http_listen = "127.0.0.1:0".parse().unwrap();
    cfg
}

#[tokio::test]
async fn canary_over_udp_and_tcp() {
    let (udp_addr, tcp_addr) = start(false).await;
    let resp = udp(udp_addr, &query(0x1111, "use-application-dns.net", 1)).await;
    assert_eq!(&resp[0..2], &[0x11, 0x11]);
    assert_eq!(wire::rcode(&resp), wire::RCODE_NXDOMAIN);

    let resps = tcp(
        tcp_addr,
        &[
            query(1, "use-application-dns.net", 1),
            query(2, "use-application-dns.net", 28),
        ],
    )
    .await;
    assert_eq!(&resps[1][0..2], &[0, 2]);
    assert!(resps.iter().all(|r| wire::rcode(r) == wire::RCODE_NXDOMAIN));
}

async fn http_get(addr: SocketAddr, path: &str) -> String {
    let mut s = TcpStream::connect(addr).await.unwrap();
    s.write_all(format!("GET {path} HTTP/1.1\r\nHost: x\r\n\r\n").as_bytes())
        .await
        .unwrap();
    let mut out = String::new();
    s.read_to_string(&mut out).await.unwrap();
    out
}

#[tokio::test]
async fn metrics_and_readiness_are_served() {
    let dienes = start_with(Config::default(), false).await;
    let admin = dienes.admin.unwrap();
    // Readiness flips once serving starts, which happens in a spawned task.
    for _ in 0..50 {
        if http_get(admin, "/readyz").await.starts_with("HTTP/1.1 200") {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(http_get(admin, "/readyz").await.starts_with("HTTP/1.1 200"));

    let count = |text: &str| -> u64 {
        let line = "dienes_dns_queries_total{transport=\"udp\",path=\"local\"} ";
        text.lines()
            .find_map(|l| l.strip_prefix(line))
            .unwrap()
            .parse()
            .unwrap()
    };
    let before = count(&http_get(admin, "/metrics").await);
    udp(dienes.udp, &query(9, "use-application-dns.net", 1)).await;
    assert!(count(&http_get(admin, "/metrics").await) > before);
}

#[tokio::test]
async fn a_stopped_server_releases_its_sockets() {
    let mut cfg = Config::default();
    cfg.server.listen = "127.0.0.1:0".parse().unwrap();
    cfg.metrics.listen = "127.0.0.1:0".parse().unwrap();
    let server = dienes::bind(&cfg).await.unwrap();
    let (udp_addr, tcp_addr) = (server.udp_addr(), server.tcp_addr());
    let admin = server.admin_addr().unwrap();
    let stopped = server
        .serve_until(tokio::time::sleep(Duration::from_millis(100)))
        .await;
    assert!(stopped.is_ok());

    UdpSocket::bind(udp_addr).await.expect("UDP released");
    TcpListener::bind(tcp_addr).await.expect("TCP released");
    TcpListener::bind(admin)
        .await
        .expect("admin listener released");
}

#[tokio::test]
async fn rerouting_requires_a_proxy() {
    let mut cfg = Config::default();
    cfg.reroute.redirect_ip = Some(REDIRECT);
    let err = dienes::bind(&cfg).await.err().expect("bind must fail");
    assert!(err.to_string().contains("proxy"), "{err}");
}

#[tokio::test]
async fn the_admin_ui_needs_the_metrics_listener() {
    let mut cfg = Config::default();
    cfg.admin.enabled = true;
    cfg.metrics.enabled = false;
    let err = dienes::bind(&cfg).await.err().expect("bind must fail");
    assert!(err.to_string().contains("[metrics]"), "{err}");
}

#[tokio::test]
async fn malformed_query_gets_formerr() {
    let (udp_addr, _) = start(false).await;
    let mut msg = query(5, "a.b", 1);
    msg.truncate(msg.len() - 3);
    let resp = udp(udp_addr, &msg).await;
    assert_eq!(wire::rcode(&resp), wire::RCODE_FORMERR);
}

#[tokio::test]
#[ignore = "needs Internet access"]
async fn resolves_through_doh_and_caches() {
    let (udp_addr, tcp_addr) = start(true).await;

    let t = Instant::now();
    let first = udp(udp_addr, &query(0xA1, "example.com", 1)).await;
    let miss = t.elapsed();
    assert_eq!(&first[0..2], &[0, 0xA1]);
    assert_eq!(wire::rcode(&first), wire::RCODE_NOERROR);
    assert!(answers(&first) >= 1);

    let t = Instant::now();
    let second = udp(udp_addr, &query(0xA2, "EXAMPLE.com", 1)).await;
    let hit = t.elapsed();
    assert_eq!(&second[0..2], &[0, 0xA2]);
    assert_eq!(answers(&second), answers(&first));
    // The question keeps the client's letter case.
    assert_eq!(&second[13..20], b"EXAMPLE");
    // Timings over the real network are informative only: comparing them is flaky, and the
    // cache path itself is covered by the unit tests.
    println!("cache miss: {miss:?} · cache hit: {hit:?}");

    let resps = tcp(
        tcp_addr,
        &[
            query(3, "example.com", 28),
            query(4, "dienes-does-not-exist.invalid", 1),
        ],
    )
    .await;
    assert_eq!(wire::rcode(&resps[0]), wire::RCODE_NOERROR);
    assert_eq!(wire::rcode(&resps[1]), wire::RCODE_NXDOMAIN);
}

#[tokio::test]
#[ignore = "needs Internet access"]
async fn concurrent_misses_are_coalesced_and_answered() {
    let (udp_addr, _) = start(true).await;
    let mut handles = Vec::new();
    for i in 0..20u16 {
        handles.push(tokio::spawn(async move {
            udp(udp_addr, &query(i, "wikipedia.org", 1)).await
        }));
    }
    for (i, h) in handles.into_iter().enumerate() {
        let resp = h.await.unwrap();
        assert_eq!(u16::from_be_bytes([resp[0], resp[1]]), i as u16);
        assert_eq!(wire::rcode(&resp), wire::RCODE_NOERROR);
    }
}

#[tokio::test]
#[ignore = "needs Internet access"]
async fn blocked_domain_is_rerouted() {
    // Port 1 is closed or filtered on real servers, so every probe fails.
    let udp_addr = start_with(reroute_config(1).await, true).await.udp;

    let t = Instant::now();
    let resp = udp(udp_addr, &query(1, "example.com", wire::TYPE_A)).await;
    println!("rerouted A (probe budget included): {:?}", t.elapsed());
    let (ips, ttls) = a_answers(&resp);
    assert_eq!(ips, [REDIRECT]);
    assert!(ttls.iter().all(|&t| t <= 60));

    for qtype in [wire::TYPE_AAAA, wire::TYPE_HTTPS] {
        let resp = udp(udp_addr, &query(2, "example.com", qtype)).await;
        assert_eq!(wire::rcode(&resp), wire::RCODE_NOERROR);
        assert_eq!(answers(&resp), 0, "qtype {qtype} must be NODATA");
    }
}

#[tokio::test]
#[ignore = "needs Internet access"]
async fn named_domain_is_rerouted_outside_candidate_ranges() {
    let mut cfg = reroute_config(1).await;
    cfg.reroute.candidate_ranges = Vec::new();
    cfg.reroute.domains = vec!["example.com".into()];
    let udp_addr = start_with(cfg, true).await.udp;

    let t = Instant::now();
    let resp = udp(udp_addr, &query(1, "www.example.com", wire::TYPE_A)).await;
    println!("rerouted A for a named domain: {:?}", t.elapsed());
    assert_eq!(a_answers(&resp).0, [REDIRECT]);

    let resp = udp(udp_addr, &query(2, "example.org", wire::TYPE_A)).await;
    let ips = a_answers(&resp).0;
    assert!(!ips.is_empty() && !ips.contains(&REDIRECT));
}

#[tokio::test]
#[ignore = "needs Internet access"]
async fn blocked_ips_are_replaced_by_a_reachable_substitute() {
    // Only the local listener answers on its port: the real IPs look blocked, the substitute
    // (127.0.0.1) reachable.
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mut cfg = reroute_config(listener.local_addr().unwrap().port()).await;
    cfg.reroute.candidate_ranges = vec![CandidateRange::Substituted(SubstitutedRange {
        range: "0.0.0.0/0".into(),
        substitute: Ipv4Addr::LOCALHOST,
    })];
    let udp_addr = start_with(cfg, true).await.udp;

    let resp = udp(udp_addr, &query(1, "example.com", wire::TYPE_A)).await;
    let (ips, ttls) = a_answers(&resp);
    assert_eq!(ips, [Ipv4Addr::LOCALHOST]);
    assert!(ttls.iter().all(|&t| t <= 60));
    let resp = udp(udp_addr, &query(2, "example.com", wire::TYPE_AAAA)).await;
    assert_eq!(answers(&resp), 0, "AAAA follows the replaced A answer");
}

#[tokio::test]
#[ignore = "needs Internet access"]
async fn reachable_domain_keeps_real_ips_with_short_ttl() {
    let udp_addr = start_with(reroute_config(443).await, true).await.udp;
    let resp = udp(udp_addr, &query(1, "example.com", wire::TYPE_A)).await;
    let (ips, ttls) = a_answers(&resp);
    assert!(!ips.is_empty());
    assert!(!ips.contains(&REDIRECT));
    assert!(ttls.iter().all(|&t| t <= 60));

    let resp = udp(udp_addr, &query(2, "example.com", wire::TYPE_AAAA)).await;
    assert!(answers(&resp) > 0);
}

#[tokio::test]
#[ignore = "needs Internet access"]
async fn rerouted_tls_reaches_the_real_server() {
    let dienes = start_with(reroute_config(1).await, true).await;
    let resp = udp(dienes.udp, &query(1, "example.com", wire::TYPE_A)).await;
    assert_eq!(a_answers(&resp).0, [REDIRECT]);

    // The client would now connect to REDIRECT:443, which is the forwarder.
    let mut tls = TcpStream::connect(dienes.https.unwrap()).await.unwrap();
    tls.write_all(&client_hello("example.com")).await.unwrap();
    let mut first = [0u8; 1];
    tokio::time::timeout(Duration::from_secs(5), tls.read_exact(&mut first))
        .await
        .expect("no answer through the tunnel")
        .unwrap();
    // A real TLS server answered: a handshake record or an alert.
    assert!(matches!(first[0], 0x15 | 0x16), "got {:#x}", first[0]);
}
