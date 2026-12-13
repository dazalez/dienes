<p align="center">
  <img src="docs/logo.svg" alt="dienes" width="128">
</p>

<h1 align="center">dienes</h1>

<p align="center">
  <b>A DNS server for your network that detects IPs blocked by your ISP and routes only that traffic through a proxy
  (a VPN, a VPS…), without touching your router or configuring each device.</b>
</p>

<p align="center">
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-MIT-12807a" alt="License: MIT"></a>
  <a href="Cargo.toml"><img src="https://img.shields.io/badge/Rust-1.89%2B-12807a?logo=rust&logoColor=white" alt="Rust 1.89+"></a>
  <a href="#roadmap"><img src="https://img.shields.io/badge/Status-early_but_functional-e0a100" alt="Status: early but functional"></a>
</p>

<p align="center">
  <a href="#how-it-works"><img src="https://img.shields.io/badge/Upstream-DNS_over_HTTPS-12807a" alt="Upstream: DNS over HTTPS"></a>
  <a href="#monitoring"><img src="https://img.shields.io/badge/Metrics-Prometheus-12807a?logo=prometheus&logoColor=white" alt="Metrics: Prometheus"></a>
  <a href="Dockerfile"><img src="https://img.shields.io/badge/Docker-ready-12807a?logo=docker&logoColor=white" alt="Docker"></a>
  <a href="deploy/kubernetes.yaml"><img src="https://img.shields.io/badge/Kubernetes-ready-12807a?logo=kubernetes&logoColor=white" alt="Kubernetes"></a>
</p>

> **Status:** early but functional. Resolution, block detection (probes, configured domains and optional public
> feeds of IPs or domains), rerouting through the proxy or to substitute addresses, metrics, a web administration UI
> (with optional SQLite persistence and configuration editing) and packaging are in place. See the
> [roadmap](#roadmap).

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

The full path of a query, from the cache to the policy and a rerouted connection:

![How a DNS query moves through dienes](docs/request-flow.svg)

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
- Both keep `[storage]` (the SQLite file) on a volume mounted at `/data`, owned by the image's non-root user.
- Both leave the configuration file writable, so the web UI can edit it: Compose mounts `config.toml` from the host
  (owned by UID 65532), and Kubernetes keeps it in `/data`, copied from the ConfigMap on the first start only.

Then point your DNS server at dienes and go through the
[deployment checklist](docs/architecture.md#checking-a-deployment).

## Monitoring

With `[http]` enabled (the default), port 9153 serves:

| Path | Content |
|---|---|
| `/metrics` | Prometheus metrics: DNS queries and latency by path (cache, resolved, stale, failed, local), upstream failures, probe verdicts, rerouted, substituted and filtered answers, tunnels, bytes, proxy health and feed status |
| `/healthz` | `200` while the process is alive |
| `/readyz` | `200` once DNS is being served; it does not depend on the proxy |

### Web administration

With `[web] enabled = true`, the same port also serves a web UI in English and Spanish (log in with the
`DIENES_ADMIN_USERNAME` and `DIENES_ADMIN_PASSWORD` environment variables):

- **Overview:** queries, cache hits, latency (mean and p95), answers the policy changed, tunnels and proxied traffic,
  over the last hour, 24 hours, 7 or 30 days; proxy and block feed status.
- **Queries:** every answered query with the path it took through dienes: cache or upstream (and which one), what
  the policy did (kept, filtered, substituted, rerouted…) and why (a feed, a probe, a cached verdict…).
- **Rerouting:** the route table, open tunnels and recent forwarded or rejected connections.
- **Detector:** block feeds, proxy health and cached probe verdicts.
- **Backup:** size of the database and buttons to export it or import a previous export (with `[storage] path`).
- **Configuration:** the configuration file, edited as text, validated before it is saved and applied without
  restarting the process.

The query log and the top lists need `[web] query_log = true`: DNS queries are private, so they are not kept by
default. Nothing is added to the time a query waits: time series come from snapshots of the counters, and query
events are queued without waiting (measured: +0.2 µs per cache hit with the query log on).

Everything lives in memory unless `[storage] path` names a SQLite file: then the time series, the query log, the
forwarded connections and the probe verdicts survive restarts, queries and connections are kept for
`retention` (15 days by default), and the **Backup** page downloads the whole file or replaces its contents with a
previous download. Expect about 150 bytes per logged query on disk (20 000 queries a day for 15 days: ~45 MB). The
login cookie is not marked `Secure`, since dienes serves plain HTTP: keep the port on your LAN or
behind an HTTPS reverse proxy.

## Configuration

A TOML file; every field is optional. [`config.example.toml`](config.example.toml) lists every option with its
default value:

Durations are a whole number and a unit (`"150ms"`, `"2s"`, `"5m"`, `"1h"`, `"1d"`). Options ending in `_ttl` are
DNS TTLs answered to clients, in whole seconds; `*_lifetime` is how long dienes keeps something itself.

| Section | Controls |
|---|---|
| `[dns]` | Listen address, UDP readers, TCP idle timeout |
| `[upstream]` | DoH resolvers (`[[upstream.servers]]`: URL + bootstrap IPs) and timeouts |
| `[cache]` | Capacity and min/max TTL; `[cache.negative]`, `[cache.stale]` (serve-stale) and `[cache.prefetch]` |
| `[candidates]` | IP ranges that may be blocked (Cloudflare by default, each with an optional substitute address) and domains whose IPs are always candidates |
| `[probe]` | Ports, budget, timeout, concurrency and how long verdicts are reused |
| `[feeds]` | URLs of lists of blocked IPs (`blocked_ips`) and of always rerouted domains (`rerouted_domains`), refresh interval, timeout and maximum age |
| `[reroute]` | `answer_ip` (enables rerouting), TTL of rerouted answers, route lifetime and domains always rerouted without probing |
| `[forwarder]` | Listen addresses (443/80), handshake timeout and connection limit |
| `[proxy]` | Address of the HTTP `CONNECT` proxy, its timeout and health checks |
| `[http]` | Address of the `/metrics`, `/healthz` and `/readyz` endpoints and of the web UI |
| `[web]` | Web administration UI, login lifetime, query log and the capacity of the query and connection logs |
| `[storage]` | SQLite file that keeps the web UI's history and the probe verdicts across restarts, and how long it keeps queries |

To enable rerouting, set both `reroute.answer_ip` (the LAN IP of dienes) and `proxy.address`. Proxy credentials,
if needed, are read from the `DIENES_PROXY_USERNAME` and `DIENES_PROXY_PASSWORD` environment variables, and the
web UI login from `DIENES_ADMIN_USERNAME` and `DIENES_ADMIN_PASSWORD`.

### Migrating from 0.8 or earlier

0.9.0 reorganised the configuration and files in the former layout are rejected. Every duration now takes a unit
(`timeout_ms = 2000` becomes `timeout = "2s"`), and options moved as follows:

| Before | Now |
|---|---|
| `[server]` | `[dns]` |
| `[cache]` `max_entries` | `[cache]` `capacity` |
| `[cache]` `negative_max_ttl`, `negative_default_ttl` | `[cache.negative]` `max_ttl`, `default_ttl` |
| `[cache]` `stale_window_secs`, `stale_ttl`, `stale_refresh_timeout_ms` | `[cache.stale]` `max_age`, `ttl`, `refresh_timeout` |
| `[cache]` `prefetch_threshold`, `prefetch_min_ttl` | `[cache.prefetch]` `threshold`, `min_ttl` |
| `[reroute]` `candidate_ranges` | `[candidates]` `ranges` |
| `[reroute]` `domains` (plain entries) | `[candidates]` `domains` |
| `[reroute]` `domains` (`{ domain = "…", always = true }`) | `[reroute]` `domains` |
| `[reroute]` `probe_ports`, `probe_budget_ms`, `probe_timeout_ms`, `max_concurrent_probes` | `[probe]` `ports`, `budget`, `timeout`, `max_concurrent` |
| `[reroute]` `reachable_ttl_secs`, `blocked_ttl_secs` | `[probe]` `reachable_lifetime`, `blocked_lifetime` |
| `[reroute]` `feed_refresh_secs`, `feed_timeout_ms`, `feed_max_age_secs` | `[feeds]` `refresh_interval`, `timeout`, `max_age` |
| `[[reroute.feeds]]` with `type = "ips"` / `"domains"` | its URL in `[feeds]` `blocked_ips` / `rerouted_domains` |
| `[reroute]` `redirect_ip`, `route_ttl_secs` | `[reroute]` `answer_ip`, `route_lifetime` |
| `[forwarder]` `https_listen`, `http_listen` | `[forwarder]` `listen_https`, `listen_http` |
| `[forwarder]` `proxy`, `connect_timeout_ms`, `health_interval_secs`, `health_target` | `[proxy]` `address`, `connect_timeout`, `health_interval`, `health_target` |
| `[metrics]` | `[http]` |
| `[admin]` `session_ttl_secs`, `query_log_size`, `connection_log_size` | `[web]` `session_lifetime`, `query_log_capacity`, `connection_log_capacity` |
| `[storage]` `retention_days` | `[storage]` `retention` |

With Kubernetes the file lives in `/data` and is not copied again from the ConfigMap: update the ConfigMap and
delete `/data/config.toml` when upgrading, so the new one is copied at the next start (or convert the file in place).

dienes watches its configuration file and applies a valid change on its own, whether it comes from the web UI or
from an editor: it rebuilds every component in the same process, so the cache starts empty and open tunnels are cut.
An invalid file is ignored and the previous configuration keeps running.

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
   refreshed with conditional requests; listed IPs are blocked without probing, and the feed decides only the entries
   it lists. A control probe through the proxy tells «blocked by the ISP» from «server down».
5. [x] **Observability and packaging:** Prometheus metrics, `/healthz` and `/readyz`, a minimal non-root container
   image, and deployment examples for Docker Compose (next to gluetun) and Kubernetes.
6. [x] **Domains and substitutes:** configured domains whose IPs are always probed, whatever their range, or that
   are always rerouted, for blocks by SNI or HTTP Host; feeds of blocked domains, always rerouted; and an optional
   substitute address per candidate range, answered instead of rerouting through the proxy.
7. [x] **Web administration:** a login-protected web UI served by dienes, with time series, an opt-in query log that
   explains how each answer was decided, the route table, forwarded connections and the detector's state.
8. [x] **Persistence:** an optional embedded SQLite file keeps the web UI's history and the probe verdicts across
   restarts, with export and import from the web UI for backups.
9. [x] **Configuration from the web UI:** the configuration file is watched and applied without restarting the
   process, and the web UI shows, validates and edits it.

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

The web UI lives in `web/` (Vue, Vite, naive-ui, ECharts) and is embedded in the binary at build time when
`web/dist` exists; without it, dienes still builds and the UI explains how to build it:

```sh
cd web && npm ci && npm run build   # then build dienes again
npm run dev                         # development server, with /api proxied to a running dienes on 127.0.0.1:9153
```

## License

[MIT](LICENSE)
