# dienes — Architecture

## Problem

Some ISPs block access to websites **by IP address**. The case that motivates dienes is the LaLiga blocking in Spain:
during football matches, ISPs drop traffic to IPs of shared CDNs (mostly Cloudflare), taking down thousands of
legitimate websites that share those IPs.

Changing DNS does not help: a public resolver (Cloudflare, Quad9…) returns the correct IP, but the ISP drops traffic to
it. **That specific traffic** has to leave through another path (a VPN, a VPS…), without rerouting everything else and
without configuring every device.

## Solution

dienes is a DNS server that:

1. Resolves through public resolvers over DoH (it never uses the ISP's DNS).
2. Checks whether the resolved IPs are blocked from the ISP connection.
3. If they are, answers with **its own IP** instead of the real one, or with a reachable **substitute** address
   configured for their range: anycast CDNs such as Cloudflare serve any of their sites on any of their addresses, so
   another of them may not be blocked.
4. Clients then connect to dienes on 80/443; a built-in **SNI/Host forwarder** reads the domain from the connection and
   forwards it, without decrypting it, through an **HTTP `CONNECT` proxy** whose exit is not blocked (for example
   [gluetun](https://github.com/qdm12/gluetun) with `HTTPPROXY=on` connected to a VPN).

No router control and no client software are needed: clients only have to use dienes as their DNS, directly or
through the network's existing DNS server.

## Network integration

### Recommended: upstream of an existing DNS server

```
clients ──DNS──> AdGuard Home / Pi-hole / … ──DNS──> dienes ──DoH──> Cloudflare / Quad9
                      └─ fallback if dienes does not answer ──> Cloudflare / Quad9
```

- Filtering and per-client statistics of the existing DNS are kept; DHCP is untouched.
- If dienes goes down, the existing DNS uses its fallback: the network keeps resolving, only rerouting is lost.
- Hits in the existing DNS's cache never reach dienes; misses add one LAN hop (< 1 ms).

Required settings on the existing DNS (names are AdGuard Home's, `upstream_dns`, `upstream_mode`, `fallback_dns`,
`cache_optimistic` and `cache_ttl_min` in its YAML; Pi-hole and similar have equivalents):

| Setting | Value | Why |
|---|---|---|
| Upstream | dienes **only** (plain DNS, port 53) | Any other upstream could win the race and bypass rerouting |
| Upstream mode | `load_balance` (not `parallel`, not `fastest_addr`) | `parallel` adds nothing with a single upstream; `fastest_addr` makes AdGuard probe and pick among the IPs dienes returns, duplicating its decisions |
| Fallback | Public resolvers (Cloudflare, Quad9…) | Only used when dienes does not respond: the network keeps resolving |
| Optimistic caching | **Disabled** | It serves expired answers (with a short TTL) while refreshing them: the real IP after a block has started, or dienes' IP after it has ended |
| Minimum cache TTL | `0` (not forced) | A higher value would extend rerouted answers past 60 s |

#### Two caches in a row

The DNS in front caches every answer for the TTL dienes serves. Two properties keep that from delaying decisions:

- dienes serves the **remaining** TTL of its cached answers, not the original one, so both caches expire together
  instead of adding up.
- Answers holding candidate IPs are served with at most `answer_ttl` (60 s), so a block that starts or ends reaches the
  clients within that time.

The price would be that the DNS in front asks dienes again every minute for those domains, right when dienes' own copy
has expired. To avoid paying an upstream round trip each time, dienes keeps the upstream answer for its **real** TTL
(e.g. 300 s) apart from the answer it served, and simply applies the policy again to it, with the cached verdicts.

#### Checking a deployment

With dienes behind the existing DNS server (`<dns>` below), and `<dienes>` its own address:

1. **dienes answers:** `dig @<dienes> example.com` returns addresses.
2. **The DNS in front uses dienes:** stop dienes; `dig @<dns> some-new-name.example.org` must still resolve (fallback),
   and dienes' logs must show queries again once it is back.
3. **TTLs are not stretched:** for a domain on Cloudflare, `dig @<dns> <domain>` twice, a few seconds apart, shows a
   TTL of 60 s or less that decreases; a constant or larger TTL means a forced minimum TTL or optimistic caching.
4. **During an active block** (the feed reports it in dienes' logs): for a domain on a blocked IP,
   `dig @<dns> <domain> A` returns `answer_ip`; `AAAA` and `HTTPS` return no answers; and the site loads in a
   browser. Within about a minute after the block ends, `A` returns the real addresses again.

### Standalone

DHCP hands out dienes as the **only** DNS server. A public secondary DNS would let clients bypass dienes. In this mode,
if dienes goes down, the network has no DNS.

## Deployment requirements

| Requirement | Details |
|---|---|
| Dedicated LAN IP | Clients connect to it over TCP 80/443 when a domain is rerouted (`answer_ip`). Those ports cannot be shared with another service (e.g. an ingress) |
| Ports | UDP/TCP 53 (DNS), TCP 80/443 (forwarder) |
| Direct Internet access through the ISP | For the DoH upstream, the feed and probing. **dienes must not run behind the VPN**: probes must see what clients see |
| HTTP `CONNECT` proxy | Reachable from dienes, with an unblocked exit. Optional Basic authentication |
| IPv4 | The current version only handles IPv4 (see «Limitations») |

Deployment options: plain binary, container (ports published on a LAN IP, or host networking) or Kubernetes (a
`LoadBalancer` Service with a fixed IP; with MetalLB, separate UDP and TCP Services can share the IP through
`metallb.io/allow-shared-ip`, and `externalTrafficPolicy: Local` avoids an extra hop and SNAT).

## Diagram

```
 ┌────────┐ DNS (direct or via the network's DNS) ┌──────────────── dienes (<answer_ip>) ───────────────────┐
 │ client │ ────────────────────────────────────> │ [1] DNS front end ─> [2] Response cache                 │
 │        │                                       │        │                  │ miss                        │
 │        │                                       │        │                  v                             │
 │        │                                       │        │          [3] DoH upstream ──(ISP)──> Cloudflare / Quad9
 │        │                                       │        v                                                │
 │        │                                       │  [5] Policy engine <── [4] Detector                     │
 │        │                                       │        │                ├ 4a candidate ranges           │
 │        │                                       │        │                ├ 4b block feed ───(ISP)──> feed
 │        │                                       │        │                ├ 4c TCP probe ────(ISP)──> IP:443,80
 │        │                                       │        │                └ 4d decision cache             │
 │        │                                       │        v                                                │
 │        │                                       │  [6] Route table  domain → real IPs (TTL)               │
 │        │  TCP :443/:80 (rerouted domains)      │        │                                                │
 │        │ ────────────────────────────────────> │ [7] SNI/Host forwarder ─CONNECT IP:443─> HTTP proxy ─> VPN ─> destination
 └────────┘                                       │ [8] Metrics / health / web UI                           │
                                                  └─────────────────────────────────────────────────────────┘
```

A single process: DNS, detector and forwarder share memory (the route table). dienes reaches the Internet **through the
ISP**; only rerouted traffic goes through the proxy.

## Components

Status: ✅ implemented · ⏳ pending.

### [1] DNS front end ✅
- UDP and TCP :53. Several parallel readers on one UDP socket (`udp_workers`); cache hits are answered without
  spawning a task.
- Identical concurrent queries share a single upstream resolution (*singleflight*).
- `use-application-dns.net` → NXDOMAIN (disables Firefox's built-in DoH in standalone mode).
- UDP responses larger than the client accepts are truncated (TC) so it retries over TCP.

### [2] Response cache ✅
- In memory, concurrent, honours TTLs; negative TTL derived from the SOA (RFC 2308).
- Stores the ready-to-send message and the position of each TTL: a hit only copies bytes and rewrites the ID, the
  question (keeping the client's letter case), the RD bit and the TTLs.
- Background refresh (*prefetch*) of entries queried close to expiry.
- *Serve-stale* (RFC 8767): if the upstream fails, the last known answer is served with a short TTL.
- With rerouting enabled, A/AAAA/HTTPS/SVCB answers are also kept as the upstream sent them, for their real TTL, so the
  policy can be applied again after the shorter served TTL expires without asking the upstream.
- Those answers remember the domain-feed epoch they were decided under. When a domain feed may list new names (its
  content changed, or it is up to date again), they count as expired and the policy is applied again, usually to the
  kept upstream answer; answers without candidates would otherwise keep their real IPs for their full TTL.

### [3] DoH upstream ✅
- Several DoH resolvers (RFC 8484) raced in parallel; the first valid response wins. SERVFAIL/REFUSED are only used
  when no one answers better.
- Persistent HTTP/2 with keep-alive; connections are opened at startup.
- Bootstrap IPs in the configuration: no DNS is needed to reach the resolvers.
- Replaces the upstream EDNS record (often padded over DoH) with a clean one.

### [4] Hybrid detector
- **4a Candidates** ✅: IPv4 prefixes of the affected CDNs (`[candidates] ranges`, Cloudflare's published ranges
  by default), plus every IP listed by an IP feed, plus every IP of a name in `[candidates] domains`. A name covers its
  subdomains and matches the queried name or any CNAME target of the answer. A name in `[reroute] domains` is
  instead rerouted through the proxy without probing, like a name in a domain feed: blocks by SNI or HTTP `Host` cut
  the name while its IP stays reachable, which a TCP probe cannot see. It never takes a substitute, which the same
  block would cut. Naming a CDN's CNAME target this way reroutes every site behind it. Other IPs pass straight through at no cost. Each range
  may name a `substitute` address (see [5]); for an IP in several ranges, the most specific one counts.
- **4b Block feeds** ✅ (optional, `[feeds]`): plain-text lists, one entry per line, refreshed in parallel every
  `refresh_interval` (60 s) with conditional requests (ETag / Last-Modified). A list not refreshed within `max_age`
  (10 min) is ignored on its own.
  - `blocked_ips`: addresses or CIDR ranges. An IP listed by any of them counts as blocked without probing, and any non-empty
    list means a block is active. With no IP list up to date, dienes behaves as if no feed were configured.
  - `rerouted_domains`: names, each covering its subdomains. A listed name is rerouted through the proxy without probing,
    since its block may not be by IP (e.g. by SNI). These lists never signal an active block: they are usually
    permanent, and would otherwise force synchronous probes for every candidate. For the LaLiga blocks, [hayahora.futbol](https://hayahora.futbol)
  publishes `estado/blocked-<isp>.txt` (`digi`, `movistar`, `orange`, `vodafone`) and `estado/blocked-any.txt`; the
  per-ISP list is more precise, since the «any» list also holds IPs your ISP does not block.
- **4c Probe** ✅: TCP connections to every port in `[probe] ports` (`IP:443` and `IP:80`) at once, from the ISP
  connection. The query waits at most `budget` (150 ms); past it the IP counts as blocked for that answer
  while the probe goes on up to `timeout` (2 s) and stores the definitive verdict. Any port connects →
  reachable: a server may listen on only some of them, while an ISP block cuts every port of the address (a block of
  only some ports would go unnoticed). None connects (timeout/RST/error) → control probe on the same ports.
  Singleflight per IP and a concurrency limit.
  **Control through the proxy** ✅: an IP unreachable directly is tried with `CONNECT` through the proxy. Any port
  reachable there → blocked; unreachable there too → down (rerouting would not help, so the real IP is kept). Without
  a healthy proxy it counts as blocked.
- **4d Verdict cache** ✅: IP → {reachable | blocked | down} for `reachable_lifetime`/`blocked_lifetime` (5 min).
  Re-probed in the background after 80 % of its lifetime. The feeds never discard them: they only decide the entries
  they list. With `[storage] path`, verdicts are also written to the database and read back at start with their
  remaining lifetime.

### [5] Policy engine ✅
For each IP in an A response:

| Situation | Action | Added latency |
|---|---|---|
| Not a candidate | Real IP | 0 |
| Listed by the feed | Blocked | 0 |
| Cached verdict | Apply it | 0 |
| Unknown candidate (from a range or of a name in `[candidates] domains`), whatever the feed's status | Synchronous probe within budget | ~RTT if OK; the budget if blocked (only the first time per IP) |

Only `blocked` IPs are acted on; `reachable` and `down` ones are kept. A name listed by a domain feed or in
`[reroute] domains` skips this table: all its IPs count as blocked.

Per response:
- Any answer holding candidate IPs is cached and served with a TTL of at most `answer_ttl` (60 s), so decisions are
  revisited soon after a block starts or ends.
- Some IPs OK → return **only the OK ones** (no proxy). Names are rewritten uncompressed so that dropping records never
  breaks compression pointers; responses with record types that could hold other compressed names are left as they
  are.
- All blocked, and some of their ranges have a substitute → the substitutes are probed like any IP (synchronously
  within the budget) and the reachable ones are returned, with TTL `answer_ttl`. No proxy and no route are involved,
  so this works with the proxy down too. Not for names listed by a domain feed, whose block may not be by IP.
- All blocked otherwise, or no reachable substitute → return `answer_ip` and record the domain in the route table
  [6].
- Rerouted or substituted domains: **AAAA → NODATA**; **HTTPS/SVCB (types 65/64) → NODATA** (avoids `ipv4hint`/`ipv6hint` and ECH).
  These queries are resolved together with the A record of the same name and follow its decision, so the order in
  which a browser sends them does not matter.
- Rerouting is disabled while `answer_ip` is unset: no probes, answers pass untouched.
- Proxy unhealthy → do not reroute (real IPs are returned). DNS never fails because of the proxy. Health is checked
  at startup and then every `[proxy] health_interval` (30 s) with a `CONNECT` to `health_target`.

### [6] Route table ✅
- `domain → real IPs`, in memory, kept for `route_lifetime` (10 min) after the last rerouted answer, since clients and
  any DNS in front may keep the answer cached for a while.
- It is both the **allow list** of the forwarder and the connection **target**: the forwarder never re-resolves the
  domain and never acts as an open proxy.

### [7] SNI/Host forwarder ✅
- :443 → read only the ClientHello and extract the SNI, also when it spans several TLS records or reads; :80 → the
  `Host` header. Reads are bounded in size (32 KiB) and time (`handshake_timeout`).
- Domain not in [6] → close.
- `CONNECT real_IP:port` to the proxy (with `Proxy-Authorization: Basic` when credentials are set), trying the next
  real IP if one fails; then replay the bytes already read and copy in both directions.
- At most `max_connections` forwarded connections at a time.
- No decryption: TLS stays end to end.
- QUIC: nothing listens on UDP 443, so browsers fall back to TCP. The IP should **reject** UDP 443 (not silently drop
  it) so the fallback is immediate.

### [8] Observability ✅
- Prometheus text format on `[http] listen` (`0.0.0.0:9153`), from process-wide atomic counters (cheap enough for
  the hot path) and a small built-in HTTP server:
  - `dienes_dns_queries_total{transport,path}` and the `dienes_dns_duration_seconds{path}` histogram, with `path` one
    of `cache`, `resolved`, `stale`, `failed`, `local`;
  - `dienes_dns_answers_total{decision}`: what the policy did to each answer, one of `untouched`, `kept`, `filtered`,
    `substituted`, `rerouted`, `proxy_down` (would have been rerouted) or `suppressed` (AAAA/HTTPS/SVCB emptied);
  - `dienes_upstream_failures_total`, `dienes_probes_total{verdict}`, `dienes_rerouted_answers_total`,
    `dienes_substituted_answers_total`, `dienes_filtered_answers_total`;
  - `dienes_forwarded_connections_total{protocol}`, `dienes_forwarded_connections_active`,
    `dienes_forward_rejected_total`, `dienes_forwarded_bytes_total{direction}`;
  - `dienes_proxy_healthy` and `dienes_feed_status` (IP feeds: 0 unknown, 1 no active block, 2 block active);
  - `dienes_admin_events_dropped_total`: query events the web UI lost because its queue was full.
- `/healthz`: alive. `/readyz`: serving DNS; it does **not** depend on the proxy.
- Structured logs; queries are not logged by default.

#### Web administration ✅
Optional (`[web] enabled`), on the same listener: a single-page app (Vue, naive-ui, ECharts; in English and Spanish,
following the browser's language until one is picked) built from `web/` and embedded in the binary, and a JSON API
under `/api/`. Everything but the login needs a session: a random token in an
`HttpOnly`, `SameSite=Strict` cookie, created by logging in with `DIENES_ADMIN_USERNAME` and `DIENES_ADMIN_PASSWORD`
(compared in constant time; a failed login waits 1 s). Login and logout only take JSON bodies, which a cross-site
page cannot send without a CORS preflight. `/metrics`, `/healthz` and `/readyz` stay open.

Nothing it shows costs the DNS path anything it has to wait for:
- **Time series:** every 10 s a background task snapshots the counters above and adds the differences to three
  in-memory series: 10 s steps for an hour, 1 min for a day and 1 h for 30 days.
- **Query log** (`[web] query_log`, off by default: queries are private): each answer, the fast path included,
  pushes a fixed-size event (question, client, path, the policy's decision and its cause, upstream and its time,
  up to four answer addresses) into a bounded queue with `try_send`: no waiting and no allocation, and when the queue
  is full the event is dropped and counted. A background task keeps the last `query_log_capacity` queries and counts
  names, changed names, clients and types in 10-minute buckets for the top lists (24 h, at most 2 000 names per
  bucket). Measured: a cache hit takes +0.2 µs with it on (~0.3 µs → ~0.5 µs inside dienes).
- **Decision and cause:** the policy stores in each cache entry what it did and how the deciding verdicts were
  reached (a domain feed, an IP feed, a probe within the budget, a probe past it, or a cached verdict), so a cache hit
  reports them by copying a few bytes.
- **Connections:** the forwarder records open tunnels and, once closed or rejected (no name, domain not rerouted,
  proxy failure, connection limit), the last `connection_log_capacity` of them.
- **State:** the route table, the cached verdicts, each feed list (freshness, entries, last error) and the proxy
  are read when a page asks for them.
- **Configuration:** the file, edited as text and applied by a reload (see [Reloading](#reloading-)).

#### Persistence ✅
Optional (`[storage] path`): an embedded SQLite file (`rusqlite` with SQLite compiled in) that keeps the time series,
the query log, the forwarded connections and the probe verdicts across restarts. It is never on the DNS path:
- **Writes** are queued with `try_send` (dropped and counted when the queue is full, like query events) to a thread
  that applies them in one transaction per batch, in WAL mode with `synchronous = NORMAL`: a crash loses at most the
  last batches. Every series point is upserted after each 10 s sample.
- **Reads** go through a second, read-only connection. With the database, the query log page reads from it (no
  copy in memory, `query_log_capacity` does not apply); the series, the top lists (rebuilt from the last 24 h of
  queries), the last `connection_log_capacity` connections and the verdicts are read back at start.
- **Retention:** every hour, queries and connections older than `retention` (15 days) are deleted, as are expired
  verdicts and series points beyond their range.
- **Backup:** `GET /api/backup` streams a compacted copy (`VACUUM INTO` a temporary file next to the database).
  `POST /api/backup` takes an `application/octet-stream` body (a type a cross-site page cannot send without a
  preflight), written to disk only for a logged-in session; the file must be a dienes database (`application_id`)
  of a schema version this binary reads and pass `quick_check`. Its contents then replace the database's through
  SQLite's backup API, and the series, top lists, connections and verdicts are read again.

## Configuration

A TOML file (`--config PATH` or the `DIENES_CONFIG` variable); every field has a default. See
[`config.example.toml`](../config.example.toml). Sections follow a query's path: `[dns]`, `[upstream]`, `[cache]`,
`[candidates]`, `[probe]`, `[feeds]`, `[reroute]`, `[forwarder]`, `[proxy]`, `[http]`, `[web]` and `[storage]`.
Durations are written with a unit (`"150ms"`, `"2s"`, `"5m"`, `"1d"`); `*_ttl` options are DNS TTLs in whole
seconds and `*_lifetime` how long dienes keeps something. The layout of versions before 0.9.0 is rejected (see the
README for the mapping). Proxy credentials are read from `DIENES_PROXY_USERNAME` and `DIENES_PROXY_PASSWORD`, never
from the file. Setting `reroute.answer_ip` without `proxy.address` is a startup error.

### Reloading ✅
dienes checks the file every 2 s (and at once when the web UI writes it). When it holds a valid configuration other
than the running one, every task stops, its sockets are released and every component is built again from the new
file, in the same process: the listeners are unavailable for a few milliseconds, the cache starts empty, open
tunnels are cut and what the web UI keeps only in memory is lost (with `[storage]` the history and the verdicts are
read back). Logins survive. A socket still held by a query being answered delays the new bind, retried for up to 5 s;
if the new configuration cannot start, the previous one is started again and the error is shown in the web UI. An
invalid file is never applied and its error is shown the same way.

The web UI's **Configuration** page shows the file and edits it as text, so its comments are kept: `POST
/api/config/validate` checks a text and `POST /api/config` writes it (JSON bodies only, like the login), refused when
it is not a valid configuration. The file is rewritten in place, since a bind-mounted file cannot be replaced by a
rename; the watcher does not read it while it is being written. A read-only file (a Kubernetes ConfigMap, a `:ro`
mount) is shown read-only, and changes made to it from outside are applied all the same. The Kubernetes example
therefore keeps the file on the data volume, copied from the ConfigMap only when the volume has none.

## Stack

| Piece | Choice |
|---|---|
| Language | Rust (predictable tail latency, no GC, small memory footprint) |
| Runtime | `tokio` |
| DNS messages | Minimal in-house reader/writer (`src/wire.rs`) |
| DoH upstream | `reqwest` + `rustls`, persistent HTTP/2 |
| Cache | `moka` (sync, per-entry expiry) |
| SNI | Minimal in-house ClientHello parser |
| Forwarder | `tokio::net` + bidirectional copy |
| Admin UI | Vue, Vite, naive-ui and ECharts, embedded with `include_bytes!` by `build.rs`; JSON through `serde_json` |
| Persistence | SQLite through `rusqlite` (`bundled`: compiled in, no system library; `backup` for imports) |
| Image | Web UI built with Node, release build on Debian, run on distroless `cc` as non-root, with root certificates |

## Latency budget (indicative)

| Path | Cost |
|---|---|
| Cache hit | Tens of microseconds (measured: ~35–50 µs including the local UDP round trip) |
| Miss, non-candidate or already decided IP | RTT to the DoH resolver over an open connection (measured: ~4–7 ms) |
| Miss, unknown candidate | + probe RTT, or + the budget if blocked (once per IP and TTL; measured: ~170 ms for a first rerouted answer) |
| Rerouted connection | + `CONNECT` (negligible on a LAN) + VPN RTT |

To reduce the last item: a WireGuard VPN and a nearby exit server.

## Limitations

- Only HTTP/HTTPS (80/443) is rerouted; other ports or protocols to blocked IPs keep failing.
- IPv4 only: on IPv6 networks, AAAA answers for non-rerouted domains pass through unchecked.
- Clients with their own DoH (Chrome secure DNS, Android private DNS, iCloud Private Relay) do not use dienes.
- With a DNS server in front, a decision change takes at most the served TTL to show (60 s for rerouted answers),
  provided that server has no optimistic caching or forced minimum TTL.
- Single instance: state (caches, route table) lives in process memory and is lost on restart; so do the admin UI's
  series and logs and the probe verdicts, unless `[storage] path` is set. The SQLite file must be on a local disk
  (not NFS) and used by one process at a time.
- The block feed may go down or change format; probing keeps working without it.
- A blocked IP that is neither in a candidate range nor in a feed, for a name not in `domains` nor in a domain feed,
  is never probed: its clients keep failing.
- A probe only checks that TCP connects: a block by SNI or HTTP `Host` on a reachable IP goes unseen, unless the name
  is marked `always` in `domains` or listed by a domain feed. A substitute that accepts connections but does not serve
  the site (e.g. an address outside the CDN's shared network) is not detected: check it beforehand.
- With a DNS server in front, a name added to a domain feed keeps its real IPs there until that server's copy
  expires, up to the answer's full TTL: dienes can only refresh its own cache.

## Pending

- Measure and tune the probe budget and TTLs.
