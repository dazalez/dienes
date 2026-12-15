<p align="center">
  <img src="docs/logo.svg" alt="dienes" width="128">
</p>

<h1 align="center">dienes</h1>

<p align="center">
  <b>A DNS server for your network that detects IPs blocked by your ISP and routes only that traffic through a proxy
  (a VPN, a VPS…), without touching your router or configuring each device.</b>
</p>

<p align="center">
  <a href="https://github.com/dazalez/dienes/actions/workflows/ci.yml"><img src="https://github.com/dazalez/dienes/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-MIT-12807a" alt="License: MIT"></a>
  <a href="Cargo.toml"><img src="https://img.shields.io/badge/Rust-1.89%2B-12807a?logo=rust&logoColor=white" alt="Rust 1.89+"></a>
  <a href="https://github.com/dazalez/dienes/releases/latest"><img src="https://img.shields.io/github/v/release/dazalez/dienes?color=12807a" alt="Latest release"></a>
</p>

<p align="center">
  <a href="#how-it-works"><img src="https://img.shields.io/badge/Upstream-DNS_over_HTTPS-12807a" alt="Upstream: DNS over HTTPS"></a>
  <a href="#monitoring"><img src="https://img.shields.io/badge/Metrics-Prometheus-12807a?logo=prometheus&logoColor=white" alt="Metrics: Prometheus"></a>
  <a href="Dockerfile"><img src="https://img.shields.io/badge/Docker-ready-12807a?logo=docker&logoColor=white" alt="Docker"></a>
  <a href="deploy/kubernetes.yaml"><img src="https://img.shields.io/badge/Kubernetes-ready-12807a?logo=kubernetes&logoColor=white" alt="Kubernetes"></a>
</p>

![The overview page of dienes' web UI](docs/web-overview.png)

This README covers what dienes does and how to run, configure and operate it. How it works inside, component by
component, is in [`docs/architecture.md`](docs/architecture.md).

## Why

Some ISPs block websites **by IP address**. In Spain, for example, ISPs block IPs of shared CDNs such as Cloudflare
during LaLiga football matches, taking down thousands of unrelated websites that share those IPs.

Changing your DNS does not help: Cloudflare or Quad9 return the correct IP, but the ISP drops the traffic to it. That
specific traffic has to leave through another path, without rerouting everything else and without configuring every
device.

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
   connection: with public feeds of blocked IPs, configured domains and quick TCP probes.
2. If they are, it answers with its own IP, or with a reachable substitute address configured for their range
   (anycast CDNs such as Cloudflare serve any of their sites on any of their addresses).
3. The client connects to dienes, which reads the domain from the TLS handshake (SNI) or the `Host` header and
   forwards the connection, **without decrypting it**, through an HTTP `CONNECT` proxy with an unblocked exit (for
   example [gluetun](https://github.com/qdm12/gluetun) with `HTTPPROXY=on`).

No router control and no client software are needed: clients only have to use dienes as their DNS, directly or
through the DNS server you already run. The full path of a query is drawn in the
[request flow](docs/architecture.md#request-flow).

## Requirements

| Requirement | Details |
|---|---|
| Dedicated LAN IP | Clients connect to it on TCP 80/443 when a domain is rerouted (`answer_ip`); those ports cannot be shared with another service (e.g. an ingress) |
| Ports | UDP/TCP 53 (DNS), TCP 80/443 (forwarder), TCP 9153 (metrics and web UI, optional) |
| Direct Internet access through the ISP | For the DoH upstream, the feeds and the probes. dienes must **not** run behind the VPN: probes must see what clients see |
| HTTP `CONNECT` proxy | Reachable from dienes, with an unblocked exit; optional Basic authentication |
| IPv4 network | IPv6 is not handled (see [Limitations](#limitations)) |

## Build and run

You need stable Rust (1.89 or later) and a C compiler (on Debian/Ubuntu: `build-essential`).

```sh
cargo build --release
./target/release/dienes --config config.example.toml
```

The configuration file comes from `--config PATH` (or `-c`) or the `DIENES_CONFIG` variable. Without one, dienes uses
the defaults and listens on `0.0.0.0:53`, which requires privileges for ports below 1024. To try it unprivileged, set
`[dns] listen` to `127.0.0.1:5353`:

```sh
dig @127.0.0.1 -p 5353 example.com
```

Log verbosity is controlled with `RUST_LOG` (default `info`). DNS queries are never logged by default.

## Deploy

- **Container image:** `ghcr.io/dazalez/dienes` for `linux/amd64` and `linux/arm64`, tagged `X.Y.Z`, `X.Y` and
  `latest` for each [release](https://github.com/dazalez/dienes/releases); `docker build -t dienes .` builds the same
  image locally. It is a minimal non-root image (distroless, UID 65532, with root certificates and the web UI built
  in) that reads `/etc/dienes/config.toml`. Binding ports below 1024 as non-root
  needs the `net.ipv4.ip_unprivileged_port_start=0` sysctl, which both examples below set.
- **Docker Compose next to gluetun:** [`deploy/docker-compose.yml`](deploy/docker-compose.yml) with
  [`deploy/config.toml`](deploy/config.toml). The ports are published on a dedicated LAN IP; `config.toml` is
  mounted from the host and must be owned by UID 65532 so the web UI can edit it.
- **Kubernetes:** [`deploy/kubernetes.yaml`](deploy/kubernetes.yaml), a single replica behind `LoadBalancer`
  Services sharing one fixed address (with MetalLB, `metallb.io/allow-shared-ip`; `externalTrafficPolicy: Local`
  avoids an extra hop and SNAT), with probes on `/readyz` and `/healthz`. The configuration is copied from the
  ConfigMap to `/data` on the first start only, so the web UI can edit it.
- Both keep `[storage]` (the SQLite file) on a volume mounted at `/data`. It must be a local disk (not NFS).

### Network integration

The usual setup is to make dienes the **upstream of the DNS server you already run** (AdGuard Home, Pi-hole…):

```
clients ──DNS──> AdGuard Home / Pi-hole / … ──DNS──> dienes ──DoH──> Cloudflare / Quad9
                      └─ fallback if dienes does not answer ──> Cloudflare / Quad9
```

You keep its filtering, per-client statistics and DHCP; if dienes goes down, your DNS uses its fallback and the
network keeps resolving, only rerouting is lost. Each query it does not answer itself adds one LAN hop.

Settings on that server (names are AdGuard Home's, `upstream_dns`, `upstream_mode`, `fallback_dns`,
`upstream_timeout`, `cache_enabled`, `cache_optimistic`, `cache_ttl_min`, `enable_dnssec` and
`edns_client_subnet.enabled` in its YAML; Pi-hole and similar have equivalents):

| Setting | Value | Why |
|---|---|---|
| Upstream | dienes **only** (plain DNS, port 53) | Any other upstream could win the race and bypass rerouting |
| Upstream mode | `load_balance` (not `parallel`, not `fastest_addr`) | `parallel` adds nothing with a single upstream; `fastest_addr` makes AdGuard probe and pick among the IPs dienes returns, duplicating its decisions |
| Fallback | Public resolvers (Cloudflare, Quad9…) | Only used when dienes does not respond |
| Upstream timeout | `3s` (AdGuard's default is `10s`) | dienes answers within about 2.2 s (`[upstream] timeout` plus the probe budget); while it is down, every query waits this long before the fallback |
| Cache | Disabled (recommended) | dienes' prefetch and serve-stale then see every query, and a name added to a domain feed or to `[reroute] domains` is rerouted at once; it costs one LAN hop per query |
| Optimistic caching | **Disabled**, if the cache is kept | It serves expired answers while refreshing them: the real IP after a block has started, or dienes' IP after it has ended |
| Minimum cache TTL | `0` (not forced), if the cache is kept | A higher value would stretch rerouted answers past `answer_ttl` (60 s) |
| DNSSEC | Disabled | dienes does not ask its upstreams for DNSSEC records, and a rewritten answer could not validate anyway |
| EDNS Client Subnet | Disabled | dienes does not pass it on to its upstreams |

With those settings, a block that starts or ends reaches the clients within a minute: dienes caps answers holding
candidate IPs at `answer_ttl` and serves the remaining TTL of its cached answers, so a cache kept in front expires
together with dienes'.

**Standalone:** DHCP hands out dienes as the **only** DNS server; a public secondary DNS would let clients bypass it.
In this mode, if dienes goes down, the network has no DNS.

### Checking a deployment

With `<dns>` the DNS server in front and `<dienes>` dienes' address:

1. **dienes answers:** `dig @<dienes> example.com` returns addresses.
2. **The DNS in front uses dienes:** stop dienes; `dig @<dns> some-new-name.example.org` must still resolve
   (fallback), and dienes must answer again once it is back.
3. **TTLs are not stretched:** for a domain on Cloudflare, `dig @<dns> <domain>` twice, a few seconds apart, shows a
   TTL of 60 s or less that decreases; a constant or larger TTL means a forced minimum TTL or optimistic caching.
4. **During an active block** (logs show `block feed: block active`): for a domain on a blocked IP,
   `dig @<dns> <domain> A` returns `answer_ip`; `AAAA` and `HTTPS` return no answers; and the site loads in a
   browser. Within about a minute after the block ends, `A` returns the real addresses again.
5. **QUIC falls back at once:** nothing listens on UDP 443, so browsers retry over TCP. Make sure UDP 443 to
   `answer_ip` is **rejected** (ICMP), not silently dropped, or each fallback waits for a timeout.

## Configuration

A TOML file; every field is optional and unknown fields are rejected. [`config.example.toml`](config.example.toml)
lists every option with its default value and an explanation.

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

To enable rerouting, set both `reroute.answer_ip` (the LAN IP of dienes) and `proxy.address`; `answer_ip` without a
proxy is a startup error. Secrets are read from environment variables, never from the file:

| Variable | Use |
|---|---|
| `DIENES_PROXY_USERNAME`, `DIENES_PROXY_PASSWORD` | Basic authentication with the proxy, if it needs it |
| `DIENES_ADMIN_USERNAME`, `DIENES_ADMIN_PASSWORD` | Web UI login, required with `[web] enabled` (password of at least 8 characters) |

For the LaLiga blocks, [hayahora.futbol](https://hayahora.futbol) publishes feeds of blocked IPs per ISP
(`estado/blocked-<isp>.txt`: `digi`, `masmovil`, `movistar` (also for O2), `orange`, `vodafone`) and
`estado/blocked-any.txt` for all of them; the per-ISP list is more precise.

**Reloading:** dienes watches its configuration file and applies a valid change on its own, whether it comes from the
web UI or from an editor. Every component is rebuilt in the same process: the listeners pause for a few
milliseconds, the cache starts empty, open tunnels are cut and history kept only in memory is lost; logins survive. An
invalid file, or one that cannot start (e.g. a port in use), is not applied: the previous configuration keeps
running and the error is shown in the web UI. A read-only file (a ConfigMap, a `:ro` mount) is still applied when it
changes, but the web UI shows it read-only.

## Monitoring

With `[http] enabled` (the default), port 9153 serves:

| Path | Content |
|---|---|
| `/metrics` | Prometheus metrics, listed below |
| `/healthz` | `200` while the process is alive |
| `/readyz` | `200` once DNS is being served; it does not depend on the proxy |

| Metric | Meaning |
|---|---|
| `dienes_dns_queries_total{transport,path}`, `dienes_dns_duration_seconds{path}` | Queries and their latency by `path`: `cache`, `resolved`, `stale`, `failed` or `local` (malformed queries and `use-application-dns.net`) |
| `dienes_dns_answers_total{decision}` | What the policy did to each answer: `untouched`, `kept`, `filtered`, `substituted`, `rerouted`, `proxy_down` (would have been rerouted) or `suppressed` (AAAA/HTTPS/SVCB emptied) |
| `dienes_upstream_failures_total` | Resolutions no upstream answered |
| `dienes_probes_total{verdict}` | Probe verdicts: `reachable`, `blocked` or `down` |
| `dienes_rerouted_answers_total`, `dienes_substituted_answers_total`, `dienes_filtered_answers_total` | A answers rerouted, substituted or filtered |
| `dienes_forwarded_connections_total{protocol}`, `dienes_forwarded_connections_active`, `dienes_forward_rejected_total`, `dienes_forwarded_bytes_total{direction}` | Tunnels opened, open and rejected, and the bytes they carried |
| `dienes_proxy_healthy` | 1 while the proxy passes its health checks |
| `dienes_feed_status` | IP feeds: 0 unknown (none up to date), 1 no active block, 2 block active |
| `dienes_admin_events_dropped_total` | Query events the web UI lost because a queue was full |

### Web administration

With `[web] enabled = true`, the same port also serves a web UI in English and Spanish, behind a login with the
`DIENES_ADMIN_*` variables:

- **Overview:** queries, cache hits, latency (mean and p95), answers the policy changed (filtered, substituted or
  rerouted), tunnels and proxied traffic, over the last hour, 24 hours, 7 or 30 days; proxy and block feed status.
- **Queries:** every answered query with the path it took through dienes: cache or upstream (and which one), what
  the policy did (kept, filtered, substituted, rerouted…) and why (a feed, a probe, a cached verdict…); and the top
  names, clients and types.
- **Rerouting:** the route table, open tunnels and recent forwarded or rejected connections.
- **Detector:** block feeds, proxy health and cached probe verdicts.
- **Backup:** size of the database and buttons to export it, import a previous export or prune it at once (with
  `[storage] path`).
- **Configuration:** the configuration file, edited as text, validated before it is saved and applied without
  restarting.

The query log and the top lists need `[web] query_log = true`: DNS queries are private, so they are not kept by
default. Recording them adds about 0.2 µs to a cache hit.

Everything lives in memory unless `[storage] path` names a SQLite file: then the time series, the query log, the
forwarded connections and the probe verdicts survive restarts, and queries, connections and time series are kept for
`retention` (15 days by default). Expect about 150 bytes per logged query on disk (20 000 queries a day for 15 days:
~45 MB).

The login cookie is not marked `Secure`, since dienes serves plain HTTP: keep the port on your LAN or behind an HTTPS
reverse proxy.

## Limitations

- Only HTTP/HTTPS (80/443) is rerouted; other ports or protocols to blocked IPs keep failing.
- Connections to a literal IP address, including HTTP redirects to one, involve no DNS query and are not rerouted.
- IPv4 only: on IPv6 networks, AAAA answers for non-rerouted domains pass through unchecked.
- Clients with their own DoH (Chrome secure DNS, Android private DNS, iCloud Private Relay) do not use dienes. dienes
  answers NXDOMAIN to `use-application-dns.net` so Firefox disables its built-in DoH, also behind a DNS server in
  front unless that server answers the name itself.
- A blocked IP outside the candidate ranges and the IP feeds, for a name not in `[candidates] domains`,
  `[reroute] domains` or a domain feed, is never probed: its clients keep failing.
- A probe only checks that TCP connects: a block by SNI or HTTP `Host` on a reachable IP goes unseen unless the name
  is in `[reroute] domains` or a domain feed. A block of only some ports of an address goes unseen too.
- A substitute that accepts connections but does not serve the site (e.g. an address outside the CDN's shared
  network) is not detected: check it beforehand.
- With a caching DNS server in front, a name added to a domain feed keeps its real IPs there until that server's copy
  expires, up to the answer's full TTL: dienes can only refresh its own cache.
- Single instance: caches, route table and, without `[storage] path`, the web UI's history and the probe verdicts
  live in process memory. The SQLite file must be used by one process at a time.
- The block feeds may go down or change format; probing keeps working without them.

## Roadmap

Each step is delivered working and tested before the next one starts.

1. [x] **DNS core:** DoH upstreams raced in parallel, caching (negative TTL, prefetch, serve-stale) and coalescing of
   identical queries.
2. [x] **Block detection and response policy:** candidate ranges, probes with a per-query budget, verdict cache;
   blocked IPs are filtered out or the domain is rerouted, and AAAA/HTTPS/SVCB answers follow the A decision.
3. [x] **Forwarder:** SNI/Host forwarding through an HTTP `CONNECT` proxy, with proxy health checks.
4. [x] **Block feed and control checks:** optional plain-text feeds of blocked IPs refreshed with conditional
   requests; listed IPs are blocked without probing. A control probe through the proxy tells «blocked by the ISP»
   from «server down».
5. [x] **Observability and packaging:** Prometheus metrics, `/healthz` and `/readyz`, a minimal non-root container
   image, and deployment examples for Docker Compose (next to gluetun) and Kubernetes.
6. [x] **Domains and substitutes:** configured domains whose IPs are always probed or that are always rerouted, for
   blocks by SNI or HTTP Host; feeds of blocked domains; and an optional substitute address per candidate range.
7. [x] **Web administration:** a login-protected web UI with time series, an opt-in query log that explains how each
   answer was decided, the route table, forwarded connections and the detector's state.
8. [x] **Persistence:** an optional embedded SQLite file keeps the web UI's history and the probe verdicts across
   restarts, with export and import from the web UI for backups.
9. [x] **Configuration from the web UI:** the configuration file is watched and applied without restarting the
   process, and the web UI shows, validates and edits it.

Smaller pending items:

- Idle timeout or TCP keepalive for forwarded connections, which today only end when one side closes.
- Measure and tune the probe budget and TTLs.

## Development

Commands, layout and contribution rules are in [`AGENTS.md`](AGENTS.md); the internals in
[`docs/architecture.md`](docs/architecture.md).

## License

[MIT](LICENSE)
