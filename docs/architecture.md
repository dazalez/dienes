# dienes — Architecture

How dienes works inside: the path of a query, each component and the reasons behind its design. It is the source of
truth for behaviour. What dienes is for, how to deploy and configure it, its metrics and its limitations are in the
[README](../README.md).

## Request flow

![How a DNS query moves through dienes](request-flow.svg)

A single process: DNS, detector and forwarder share memory (the route table). dienes reaches the Internet **through
the ISP**; only rerouted connections, and the control probes, go through the proxy. Rerouting, probing and the
forwarder exist only while `[reroute] answer_ip` is set; without it dienes is a caching DoH forwarder and answers
pass untouched.

Code layout is listed in [`AGENTS.md`](../AGENTS.md#layout).

## Components

Status: ✅ implemented · ⏳ pending.

### [1] DNS front end ✅
- UDP and TCP on `[dns] listen`. Several readers share one UDP socket (`udp_workers`) and answer cache hits
  synchronously, without spawning a task; misses go to a task. TCP connections carry length-prefixed messages
  (RFC 1035 §4.2.2) until `tcp_idle_timeout`.
- Malformed queries get FORMERR, other opcodes NOTIMP; packets that are not queries are dropped.
- `use-application-dns.net` → NXDOMAIN (disables Firefox's built-in DoH).
- UDP responses larger than the client accepts are truncated (TC) so it retries over TCP.

### [2] Response cache ✅
- In memory (`moka`), keyed by name and type, honouring TTLs within `[cache] min_ttl`/`max_ttl`; negative TTL from
  the SOA (RFC 2308), or `negative.default_ttl` without one.
- Stores the ready-to-send message and the position of each TTL: a hit only copies bytes and rewrites the ID, the
  question (keeping the client's letter case), the RD bit and the TTLs, which are the **remaining** ones. A DNS
  server in front therefore expires its copy together with dienes' instead of adding both TTLs up.
- *Prefetch*: a hit with less than `prefetch.threshold` of its TTL left refreshes the entry in the background.
- *Serve-stale* (RFC 8767): an expired entry is kept for `stale.max_age`; a query for it waits up to
  `stale.refresh_timeout` for a refresh and otherwise gets the old answer with TTL `stale.ttl`.
- Identical concurrent resolutions share one upstream request (*singleflight*).
- With rerouting enabled, A/AAAA/HTTPS/SVCB answers are also kept **as the upstream sent them**, for their real TTL,
  in a second cache. Answers with candidate IPs are served with at most `answer_ttl` (60 s), so a DNS server in front
  asks again every minute; the policy is then applied again to the kept answer, with the cached verdicts, instead of
  paying an upstream round trip.
- Those answers remember the domain-feed epoch they were decided under. When a domain feed may list new names (its
  content changed, or it is up to date again), they count as stale and are decided again, usually from the kept
  upstream answer; answers without candidates would otherwise keep their real IPs for their full TTL.

### [3] DoH upstream ✅
- Several DoH resolvers (RFC 8484) raced in parallel; the first valid response wins. SERVFAIL/REFUSED are only used
  when no one answers better. The whole race is bounded by `[upstream] timeout`.
- Persistent HTTP/2 (`reqwest` + `rustls`), opened at startup so the first query does not pay for the handshake.
- Bootstrap IPs in the configuration: no DNS is needed to reach the resolvers.
- Replaces the upstream EDNS record (often padded over DoH) with a clean one advertising 1232 bytes.

### [4] Detector ✅
- **4a Candidates:** IPv4 prefixes of the affected CDNs (`[candidates] ranges`, Cloudflare's published ranges by
  default), plus every IP listed by an up-to-date IP feed, plus every IP of a name in `[candidates] domains`. A name
  covers its subdomains and matches the queried name or any CNAME target of the answer, so naming a CDN's CNAME
  target covers every site behind it. A `*` label stands for exactly one label between literal ones (`abc.*.cc`
  covers `abc.x.cc`, not `abc.x.y.cc`); such names are kept in a tree of labels, so a lookup costs a few steps per
  label of the queried name whatever their number. Other IPs pass straight through at no cost. Each range may name a
  `substitute` (see [5]); for an IP in several ranges, the most specific one counts.
- **4b Feeds** (optional, `[feeds]`): plain-text lists, one entry per line (`#` starts a comment), refreshed in
  parallel every `refresh_interval` with conditional requests (ETag / Last-Modified). A failed refresh keeps the last
  content; a list not refreshed within `max_age` is ignored until it is again.
  - `blocked_ips`: addresses or CIDR ranges. A listed IP counts as blocked without probing, and any non-empty list
    means a block is active (`dienes_feed_status`, and the «block active» log line). With no IP list up to date,
    dienes behaves as if none were configured.
  - `rerouted_domains`: names, matched like `[candidates] domains`, rerouted through the proxy without probing, since
    their block may not be by IP (e.g. by SNI). They never signal an active block: such lists are usually permanent.
- **4c Probe:** TCP connections to every port in `[probe] ports` at once, from the ISP connection. Any port connects
  → reachable: a server may listen on only some of them, while an ISP block cuts every port of the address. None
  connects within `timeout` (refused, reset or silent) → control probe: the same ports through the proxy with
  `CONNECT`. Reachable there → blocked; unreachable there too → down (rerouting would not help). Without a healthy
  proxy it counts as blocked. One probe per IP at a time (singleflight), at most `max_concurrent` at once.
  A query waits at most `budget` (150 ms); past it the IP counts as blocked **for that answer** while the probe goes
  on and stores the definitive verdict.
- **4d Verdict cache:** IP → reachable, blocked or down, for `reachable_lifetime` / `blocked_lifetime` (down uses
  the blocked one); at most 100 000 entries. A hit after 80 % of the lifetime re-probes in the background. IP feeds
  never discard verdicts: they only decide the IPs they list, and are checked first. With `[storage] path`, verdicts
  are written to the database and read back at start with their remaining lifetime.

### [5] Policy engine ✅
Applied to A answers (NOERROR with addresses); the names checked are the queried one and every CNAME target.

1. A name in `[reroute] domains` or in a domain feed → reroute, skipping the rest: all its IPs count as blocked, and
   it never takes a substitute, which a block by name would cut too.
2. Otherwise each candidate IP gets a verdict:

   | Situation | Verdict | Added latency |
   |---|---|---|
   | Not a candidate | — (kept) | 0 |
   | Listed by an IP feed | Blocked | 0 |
   | Cached verdict | Reuse it | 0 |
   | Unknown candidate | Probe within the budget | ~RTT if reachable; the budget if blocked (once per IP) |

3. Only blocked IPs are acted on; reachable and down ones are kept:
   - No candidate → answer untouched (decision `untouched`), real TTL.
   - No blocked IP → answer kept (`kept`), TTL capped at `answer_ttl`.
   - Some blocked → those records are removed (`filtered`). Names are rewritten uncompressed so that dropping records
     never breaks compression pointers; responses with record types that could hold other compressed names are left
     as they are.
   - All blocked, and some of their ranges have a substitute → the substitutes are probed like any IP and the
     reachable ones are answered with TTL `answer_ttl` (`substituted`). No proxy and no route are involved, so this
     works with the proxy down.
   - All blocked otherwise → answer `answer_ip` with TTL `answer_ttl` and record the domain and its real IPs in the
     route table [6] (`rerouted`). With the proxy unhealthy the real answer is served instead (`proxy_down`): DNS
     never fails because of the proxy.
4. AAAA, HTTPS and SVCB (types 28, 65, 64) follow the A decision of the same name: they are resolved together with it,
   so the order in which a browser sends them does not matter. When the A answer was replaced (rerouted or
   substituted) they become NODATA (`suppressed`), which also hides `ipv4hint`/`ipv6hint` and ECH keys; otherwise they
   pass untouched.

The decision and its cause (`domain_config`, `domain_feed`, `ip_feed`, `over_budget`, `probed`, `cached`: the most
telling of the verdicts that decided the answer) travel with the cache entry, so a cache hit reports them by copying
a few bytes. Proxy health is checked at startup and every `[proxy] health_interval` with a `CONNECT` to
`health_target`.

### [6] Route table ✅
- `domain → real IPs`, in memory, kept for `route_lifetime` (10 min) after the last rerouted answer, since clients
  and any DNS in front may keep the answer cached for a while.
- It is both the **allow list** of the forwarder and the connection **target**: the forwarder never re-resolves the
  domain and never acts as an open proxy.

### [7] SNI/Host forwarder ✅
- `listen_https` → reads only the ClientHello and extracts the SNI, also when it spans several TLS records or reads;
  `listen_http` → the `Host` header. Reads are bounded in size (32 KiB) and time (`handshake_timeout`).
- Name not in [6] → close.
- `CONNECT real_IP:443` (or `:80`) to the proxy, with `Proxy-Authorization: Basic` when credentials are set, trying
  the next real IP if one fails; then replays the bytes already read and copies in both directions until either side
  closes.
- At most `max_connections` connections at a time; past it new ones are closed.
- Rejections are counted by reason: `busy`, `handshake` (no name, or too slow), `not_rerouted`, `proxy`.
- No decryption: TLS stays end to end. Nothing listens on UDP 443, so QUIC falls back to TCP.

### [8] Observability ✅
- Process-wide atomic counters and histograms, cheap enough for the fast path, rendered in Prometheus text format by a
  small built-in HTTP server on `[http] listen`, which also serves `/healthz` and `/readyz` (set once DNS is being
  served, independent of the proxy).
- Structured logs (`tracing`); queries are not logged by default.

#### Web administration ✅
Optional (`[web] enabled`), on the same listener: a single-page app (Vue, naive-ui, ECharts; English and Spanish,
following the browser's language until one is picked) built from `web/` and embedded in the binary by `build.rs`, and
a JSON API under `/api/`. Without `web/dist` at build time, dienes still builds and the page explains how to build
the UI.

Everything but the login needs a session: a random token in an `HttpOnly`, `SameSite=Strict` cookie, created by
logging in with `DIENES_ADMIN_USERNAME` and `DIENES_ADMIN_PASSWORD` (compared in constant time; a failed login waits
1 s) and valid for `session_lifetime`. Login, logout, configuration writes and pruning only take JSON bodies, and backup
imports `application/octet-stream`, which a cross-site page cannot send without a CORS preflight. `/metrics`,
`/healthz` and `/readyz` stay open.

Nothing it shows costs the DNS path anything it has to wait for:
- **Time series:** every 10 s a background task snapshots the counters and adds the differences to three in-memory
  series: 10 s steps for an hour, 1 min for a day and 1 h for 30 days. The overview sums those steps into 50-60
  points per range (1 min for 1 h, 30 min for 24 h, 3 h for 7 d and 12 h for 30 d, aligned to UTC), so that bars stay
  visible; latency quantiles come from the summed histograms.
- **Query log** (`[web] query_log`, off by default): each answer, the fast path included, pushes a fixed-size event
  (question, client, path, decision and cause, upstream and its time, up to four answer addresses) into a bounded
  queue with `try_send`: no waiting and no allocation; when the queue is full the event is dropped and counted. A
  background task keeps the last `query_log_capacity` queries and counts names, changed names (answers filtered,
  substituted or rerouted), clients and types in 10-minute buckets for the top lists (24 h, at most 2 000 names per
  bucket). Measured: a cache hit takes +0.2 µs with it on (~0.3 µs → ~0.5 µs inside dienes).
- **Connections:** the forwarder records open tunnels and, once closed or rejected, the last
  `connection_log_capacity` of them.
- **State:** the route table, the cached verdicts, each feed list (freshness, entries, last error) and the proxy are
  read when a page asks for them.
- **Configuration:** see [Reloading](#reloading-).

#### Persistence ✅
Optional (`[storage] path`): an embedded SQLite file (`rusqlite`, SQLite compiled in) that keeps the time series, the
query log, the forwarded connections and the probe verdicts across restarts. Its directory also takes SQLite's
temporary files (`VACUUM`, sorts too large for memory), since a container with a read-only root may have no writable
temporary directory. It is never on the DNS path:
- **Writes** are queued with `try_send` to a thread that applies them in one transaction per batch, in WAL mode with
  `synchronous = NORMAL`: a crash loses at most the last batches. Dropped query batches are counted like query
  events. Every series point is upserted after each 10 s sample.
- **Reads** go through a second, read-only connection. With the database, the query log page reads from it (no copy
  in memory, `query_log_capacity` does not apply); the series, the top lists (rebuilt from the last 24 h of queries),
  the last `connection_log_capacity` connections and the verdicts are read back at start.
- **Retention:** every hour, queries, connections and series points older than `retention` are deleted, as are
  expired verdicts and series points beyond their range; the overview and the top lists never reach further back
  than `retention` either. The file is in `auto_vacuum = INCREMENTAL` mode (older files are rebuilt once with
  `VACUUM` when opened): each pass ends with `incremental_vacuum` and a `TRUNCATE` checkpoint, so the freed pages and
  the write-ahead log go back to the disk. `POST /api/backup/prune` (JSON body) runs the same pass at once and reloads
  what the UI holds in memory.
- **Backup:** `GET /api/backup` streams a compacted copy (`VACUUM INTO` a temporary file next to the database).
  `POST /api/backup` writes the upload to disk only for a logged-in session; it must be a dienes database
  (`application_id`) of a schema version this binary reads and pass `quick_check`. Its contents then replace the
  database's through SQLite's backup API, and the series, top lists, connections and verdicts are read again.

### Reloading ✅
dienes checks the configuration file every 2 s, and at once when the web UI writes it. When it holds a valid
configuration other than the running one, every component is built again from the new file, in the same process.
Each configuration runs on a Tokio runtime of its own, dropped before the next one starts: every task it started
stops (queries being answered, open tunnels, probes, requests to the web UI), its sockets are released, and only work
that cannot be cancelled, such as a backup being written, is waited for. The SQLite writer finishes its queue before
the next configuration opens the database. What must outlive a reload (the file watcher and the login sessions) is
kept apart. If the new configuration cannot start, the previous one is started again and the error is kept for the
web UI.

`POST /api/config/validate` checks a text and `POST /api/config` writes it, refused when it is not a valid
configuration. The file is rewritten in place, since a bind-mounted file cannot be replaced by a rename; the watcher
does not read it while it is being written. Editing it as text keeps its comments.

## Stack

| Piece | Choice |
|---|---|
| Language | Rust (predictable tail latency, no GC, small memory footprint) |
| Runtime | `tokio` |
| DNS messages | Minimal in-house reader/writer (`src/wire.rs`) |
| DoH upstream | `reqwest` + `rustls`, persistent HTTP/2 |
| Caches | `moka` (sync, per-entry expiry) |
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
| Miss, unknown candidate | + probe RTT, or + the budget if blocked (once per IP and lifetime; measured: ~170 ms for a first rerouted answer) |
| Rerouted connection | + `CONNECT` (negligible on a LAN) + VPN RTT |

The measurements are the timings printed by `cargo test -- --ignored`. To reduce the last item: a WireGuard VPN and a
nearby exit server.
