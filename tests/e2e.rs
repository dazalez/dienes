//! Tests marked `#[ignore]` need Internet access: `cargo test -- --ignored`.

use std::net::{Ipv4Addr, SocketAddr};
use std::time::{Duration, Instant};

use dienes::config::Config;
use dienes::wire;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};

async fn start(warm: bool) -> (SocketAddr, SocketAddr) {
    start_with(Config::default(), warm).await
}

async fn start_with(mut cfg: Config, warm: bool) -> (SocketAddr, SocketAddr) {
    cfg.server.listen = "127.0.0.1:0".parse().unwrap();
    let server = dienes::bind(&cfg).await.unwrap();
    if warm {
        server.warm_up().await;
    }
    let addrs = (server.udp_addr(), server.tcp_addr());
    tokio::spawn(server.serve());
    addrs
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

/// Every IP is a candidate; `probe_port` decides whether they look reachable or blocked.
fn reroute_config(probe_port: u16) -> Config {
    let mut cfg = Config::default();
    cfg.reroute.redirect_ip = Some(REDIRECT);
    cfg.reroute.candidate_ranges = vec!["0.0.0.0/0".into()];
    cfg.reroute.probe_port = probe_port;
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
    println!("cache miss: {miss:?} · cache hit: {hit:?}");
    assert!(hit < miss);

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
    let (udp_addr, _) = start_with(reroute_config(1), true).await;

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
async fn reachable_domain_keeps_real_ips_with_short_ttl() {
    let (udp_addr, _) = start_with(reroute_config(443), true).await;
    let resp = udp(udp_addr, &query(1, "example.com", wire::TYPE_A)).await;
    let (ips, ttls) = a_answers(&resp);
    assert!(!ips.is_empty());
    assert!(!ips.contains(&REDIRECT));
    assert!(ttls.iter().all(|&t| t <= 60));

    let resp = udp(udp_addr, &query(2, "example.com", wire::TYPE_AAAA)).await;
    assert!(answers(&resp) > 0);
}
