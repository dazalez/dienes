# dienes

A DNS server for your network that detects IPs **blocked by your ISP** and routes only that traffic through a proxy
(a VPN, a VPS…), without touching your router or configuring each device.

> **Status:** early but functional. Resolution, block detection (probes, configured domains and optional public
> feeds of IPs or domains), rerouting through the proxy or to substitute addresses, metrics and packaging are in
> place. See the [roadmap](#roadmap).

## Why

Some ISPs block websites **by IP address**. In Spain, for example, ISPs block IPs of shared CDNs such as Cloudflare
during LaLiga football matches, taking down thousands of unrelated websites that share those IPs.

Changing your DNS does not help: Cloudflare or Quad9 return the correct IP, but the ISP drops the traffic to it.

## How it works

```
client ──DNS──> dienes ──DoH──> Cloudflare / Quad9
                  │
                  ├─ reachable IP → answers the real IP (no overhead)
                  ├─ blocked IP with a substitute → answers the substitute (e.g. another CDN address)
                  └─ blocked IP   → answers dienes' own IP
                                       │
client ──TLS :443──> dienes (reads SNI) ──CONNECT──> HTTP proxy ──> VPN ──> website
```

1. dienes resolves over DoH (it never uses the ISP's DNS) and checks whether the resulting IPs are blocked from your
   connection.
2. If they are, it answers with its own IP, or with a reachable substitute address configured for their range
   (CDNs such as Cloudflare serve any of their sites on any of their addresses).
3. The client connects to dienes, which reads the domain from the TLS handshake (SNI) or the `Host` header and
   forwards the connection, **without decrypting it**, through an HTTP `CONNECT` proxy with an unblocked exit (for
   example [gluetun](https://github.com/qdm12/gluetun) with `HTTPPROXY=on`).

The usual setup is to make dienes the **upstream of the DNS server you already run** (AdGuard Home, Pi-hole…): you
keep your filtering and, if dienes goes down, your DNS falls back to its fallback resolvers. Full details in
[`docs/architecture.md`](docs/architecture.md).

## Requirements

- A dedicated LAN IP with UDP/TCP 53 and TCP 80/443 free.
- Direct Internet access through the ISP (dienes must **not** run behind the VPN).
- An HTTP `CONNECT` proxy with an unblocked exit, reachable from dienes.
- An IPv4 network.

## Build and run

You need stable Rust (1.89 or later) and a C compiler (on Debian/Ubuntu: `build-essential`).

```sh
cargo build --release
./target/release/dienes --config config.example.toml
```

Without `--config` (or the `DIENES_CONFIG` variable) dienes uses the defaults and listens on `0.0.0.0:53`, which
requires privileges for ports below 1024. To try it unprivileged, set `listen` to `127.0.0.1:5353`:

```sh
dig @127.0.0.1 -p 5353 example.com
```

Log verbosity is controlled with `RUST_LOG` (default `info`).

## Deploy

- **Container image:** `docker build -t dienes .` builds a minimal non-root image (distroless, with root
  certificates). It reads `/etc/dienes/config.toml`. Binding ports below 1024 as non-root needs the
  `net.ipv4.ip_unprivileged_port_start=0` sysctl, which both examples below set.
- **Docker Compose next to gluetun:** [`deploy/docker-compose.yml`](deploy/docker-compose.yml) with
  [`deploy/config.toml`](deploy/config.toml).
- **Kubernetes:** [`deploy/kubernetes.yaml`](deploy/kubernetes.yaml), a single replica behind `LoadBalancer`
  Services sharing one address, with probes on `/readyz` and `/healthz`.

Then point your DNS server at dienes and go through the
[deployment checklist](docs/architecture.md#checking-a-deployment).

## Monitoring

With `[metrics]` enabled (the default), port 9153 serves:

| Path | Content |
|---|---|
| `/metrics` | Prometheus metrics: DNS queries and latency by path (cache, resolved, stale, failed, local), upstream failures, probe verdicts, rerouted, substituted and filtered answers, tunnels, bytes, proxy health and feed status |
| `/healthz` | `200` while the process is alive |
| `/readyz` | `200` once DNS is being served; it does not depend on the proxy |

## Configuration

A TOML file; every field is optional. [`config.example.toml`](config.example.toml) lists every option with its
default value:

| Section | Controls |
|---|---|
| `[server]` | Listen address, UDP readers, TCP idle timeout |
| `[upstream]` | DoH resolvers (URL + bootstrap IPs) and timeouts |
| `[cache]` | Size, min/max TTL, negative TTL, serve-stale and prefetch |
| `[reroute]` | `redirect_ip` (enables rerouting), candidate ranges (Cloudflare by default, each with an optional substitute address), domains whose IPs are always candidates, probing, TTLs, and block feeds (`[[reroute.feeds]]`: URL and `type`, `ips` or `domains`) |
| `[forwarder]` | Proxy address, listen addresses (443/80), timeouts, connection limit and proxy health checks |
| `[metrics]` | Address of the `/metrics`, `/healthz` and `/readyz` endpoints |

Since 0.2.0 the block feeds live in `[[reroute.feeds]]` with a declared `type`, and the old `[feed]` section is
rejected: move each URL of `[feed] urls` to its own `[[reroute.feeds]]` with `type = "ips"`, and `refresh_secs`,
`timeout_ms` and `max_age_secs` to `[reroute]` as `feed_refresh_secs`, `feed_timeout_ms` and `feed_max_age_secs`.

To enable rerouting, set both `reroute.redirect_ip` (the LAN IP of dienes) and `forwarder.proxy`. Proxy credentials,
if needed, are read from the `DIENES_PROXY_USERNAME` and `DIENES_PROXY_PASSWORD` environment variables.

## Using it with AdGuard Home / Pi-hole

Set dienes as the **only** upstream, public resolvers as fallback and the upstream mode to load balancing (not
parallel requests, not fastest IP). Disable optimistic caching and any forced minimum TTL: otherwise your DNS could
bypass dienes or serve outdated decisions. dienes is built to sit behind a caching DNS: its served TTLs keep both caches
in step, and decisions reach clients within a minute. Settings, explanation and a checklist to verify a deployment are
in [`docs/architecture.md`](docs/architecture.md#network-integration).

## Roadmap

Each step is delivered working and tested before the next one starts.

1. [x] **DNS core:** DoH upstreams raced in parallel, caching (negative TTL, prefetch, serve-stale) and coalescing of
   identical queries.
2. [x] **Block detection and response policy:** candidate ranges, probes with a per-query budget, verdict cache; blocked
   IPs are filtered out or the domain is rerouted, and AAAA/HTTPS/SVCB answers follow the A decision.
3. [x] **Forwarder:** SNI/Host forwarding through an HTTP `CONNECT` proxy, with proxy health checks.
4. [x] **Block feed and control checks:** optional plain-text feed of blocked IPs (e.g. hayahora.futbol for LaLiga)
   refreshed with conditional requests; listed IPs are blocked without probing, and outside an active block no query
   waits for a probe. A control probe through the proxy tells «blocked by the ISP» from «server down».
5. [x] **Observability and packaging:** Prometheus metrics, `/healthz` and `/readyz`, a minimal non-root container
   image, and deployment examples for Docker Compose (next to gluetun) and Kubernetes.
6. [x] **Domains and substitutes:** configured domains whose IPs are always probed, whatever their range; feeds of
   blocked domains, always rerouted; and an optional substitute address per candidate range, answered instead of
   rerouting through the proxy.

Smaller pending items:

- Idle timeout or TCP keepalive for forwarded connections, which today only end when one side closes.
- Check that UDP 443 to dienes is rejected rather than dropped, so browsers fall back from QUIC to TCP at once.

## Development

```sh
cargo test                       # offline tests
cargo test -- --ignored          # end-to-end tests against real resolvers (needs Internet access)
cargo clippy --all-targets -- -D warnings
cargo fmt --check
```

## License

[MIT](LICENSE)
