# AGENTS.md

Guidance for AI coding agents (and humans) working on dienes.

## Project

dienes is a DNS server that detects IPs blocked by the ISP and reroutes only that traffic through an HTTP `CONNECT`
proxy, via a built-in SNI/Host forwarder. Read [`docs/architecture.md`](docs/architecture.md) before changing
behaviour: it is the source of truth for components and policy.

This is a **public, self-contained** project that anyone can run in their homelab.

## Layout

| Path | Contents |
|---|---|
| `src/wire.rs` | Minimal DNS wire-format reader/writer for the hot path |
| `src/cache.rs` | Response cache (ready-to-send messages, TTL rewriting, prefetch, serve-stale) |
| `src/upstream.rs` | DoH client racing several resolvers |
| `src/singleflight.rs` | Coalescing of identical concurrent work |
| `src/resolver.rs` | Fast path (sync) and slow path (upstream + policy) |
| `src/policy.rs` | Rewrites answers from probe verdicts: keep, filter or reroute |
| `src/detector.rs` | Candidate check, TCP probes with a budget, verdict cache |
| `src/ranges.rs` | IPv4 prefix set, and prefix map with the most specific match |
| `src/domains.rs` | Domain set matching names and their subdomains, with single-label wildcards |
| `src/feed.rs` | Public lists of currently blocked IPs or domains, and the «block active» signal |
| `src/routes.rs` | Rerouted domains and their real IPs |
| `src/forwarder.rs` | 443/80 listeners that tunnel rerouted connections through the proxy |
| `src/sniff.rs` | Destination name from a TLS ClientHello (SNI) or an HTTP `Host` header |
| `src/proxy.rs` | HTTP `CONNECT` client and proxy health |
| `src/server.rs` | UDP/TCP front end |
| `src/config.rs` | TOML configuration |
| `src/reload.rs` | Configuration file: watched for changes, written by the admin UI, outcome of the last reload |
| `src/metrics.rs` | Process-wide counters and their Prometheus rendering |
| `src/admin.rs` | HTTP listener: `/metrics`, `/healthz`, `/readyz` and, when enabled, the web UI |
| `src/events.rs` | Fixed-size query events, queued without waiting for the admin UI |
| `src/stats.rs` | Time series, query log, top lists and connection log of the admin UI (background only) |
| `src/store.rs` | Optional SQLite persistence of the admin UI's history and the probe verdicts; backup export/import |
| `src/web.rs` | Admin UI login, JSON API and the embedded single-page app |
| `build.rs` | Embeds `web/dist` in the binary |
| `web/` | Admin UI: Vue, Vite, naive-ui, ECharts; texts in `web/src/i18n/` (English and Spanish, same keys) |
| `tests/e2e.rs` | End-to-end tests against the real server |
| `config.example.toml` | Every option with its default value |
| `Dockerfile`, `deploy/` | Container image and deployment examples (Docker Compose, Kubernetes) |
| `.github/workflows/` | CI, and the release that publishes the image |

## Commands

```sh
cargo build
cargo test                                  # offline tests
cargo test -- --ignored                     # end-to-end tests against real resolvers (needs Internet access)
cargo clippy --all-targets -- -D warnings
cargo fmt --check
cd web && npm ci && npm run build           # admin UI, embedded by the next cargo build
cd web && npm run dev                       # UI dev server, /api proxied to a dienes on 127.0.0.1:9153
```

Building needs stable Rust (see `rust-version` in `Cargo.toml`) and a C compiler.

## Definition of done

A change is finished only when `cargo fmt --check`, `cargo clippy --all-targets -- -D warnings` and `cargo test` pass.
Run `cargo test -- --ignored` when touching resolution, caching, upstreams or the server.

## Rules

### Language and content
- Everything in the repository is in **English**: code, comments, logs, errors, docs.
- Nothing environment-specific: no real IPs, hostnames, service names, credentials or references to anyone's
  infrastructure. Examples use generic values; products (gluetun, AdGuard Home, Pi-hole, MetalLB) appear only as
  examples.

### Comments
- Keep comments to the strict minimum.
- A comment must never just restate what the code already says. Comment only what the code cannot express: the
  *why*, a non-obvious invariant, a protocol detail (cite the RFC), or a trap the next reader would fall into.
- Prefer clear names and small functions over explanatory comments.

### Performance
- Latency is the main non-functional goal. The fast path (`Resolver::try_fast` and what it calls) must stay
  synchronous: no `.await`, no locks held across awaits, and no allocations beyond building the response.
- Anything that can wait (refreshes, probes, feed updates) runs in the background, never on the client's path.
- Back performance claims with measurements (e.g. the timings printed by the end-to-end tests).

### Dependencies
- Keep them minimal. Prefer the standard library or a small in-house implementation when it is simple and on the hot
  path. Justify every new crate in the change description.

### Configuration
- Every field has a default and unknown fields are rejected (`#[serde(default, deny_unknown_fields)]`).
- When adding or changing an option, update `config.example.toml` and the README table.
- Secrets (e.g. proxy credentials) come from environment variables, never from the configuration file.

### Privacy
- Do not log DNS queries by default.

### Tests
- Every behaviour change comes with tests. Unit tests live next to the code; tests that need the network go in
  `tests/` and are marked `#[ignore = "needs Internet access"]`.
- Tests must not depend on third parties' DNS data that may change (use `.invalid` for nonexistent names).

### Git
- The main branch is `main`.
- Commit messages start with a lowercase verb (`add …`, `fix …`, `update …`).
- A version bump changes `version` in `Cargo.toml` and `Cargo.lock` and the image tag in `deploy/kubernetes.yaml` and
  `deploy/docker-compose.yml`, in one commit (`bump version to X.Y.Z`).
- Pushing the tag `vX.Y.Z` on that commit runs `.github/workflows/release.yml`: it checks the tag against
  `Cargo.toml`, publishes the image `ghcr.io/dazalez/dienes` (amd64 and arm64) and creates the GitHub release.
- `.github/workflows/ci.yml` runs fmt, clippy, the offline tests and the web UI build on every push to `main` and every
  pull request.

### Documentation
Each fact lives in one place; link to it instead of repeating it:
- `README.md`: purpose, requirements, deployment and network integration, configuration overview and environment
  variables, metrics and web UI from the user's side, limitations, roadmap.
- `docs/architecture.md`: internals, component by component, with their status markers (✅/⏳); stack; latency.
- `docs/request-flow.svg`: the path of a query through the resolver, the policy and the forwarder.
- `config.example.toml`: every option, its default and what it does.
- `AGENTS.md`: layout, commands and rules for contributors.

When a component changes status or behaviour, update its section and status marker in `docs/architecture.md`, the
request flow diagram if the path changes, and the roadmap and limitations in `README.md`.
