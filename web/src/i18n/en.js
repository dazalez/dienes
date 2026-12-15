export default {
  nav: {
    overview: "Overview",
    queries: "Queries",
    routing: "Rerouting",
    detector: "Detector",
    backup: "Backup",
    config: "Configuration",
    theme: "Theme",
    themes: { light: "Light", dark: "Dark", auto: "System" },
    language: "Language",
    menu: "Menu",
    logout: "Log out {user}"
  },
  login: {
    username: "Username",
    password: "Password",
    submit: "Log in",
    wrong: "Wrong username or password."
  },
  common: {
    refresh: "Refresh",
    nothing: "Nothing yet",
    ago: "{time} ago",
    live: "Live",
    paused: "Paused",
    rerouting_off: "Rerouting is off"
  },
  overview: {
    title: "Overview",
    subtitle: "How dienes answered and what it rerouted.",
    updated_every: "Updated every {secs} s.",
    ranges: { "1h": "1 hour", "24h": "24 hours", "7d": "7 days", "30d": "30 days" },
    load_error: "Cannot load the statistics",
    status: {
      proxy: "Proxy",
      feed: "IP block feed",
      query_log: "Query log",
      uptime: "Uptime",
      upstreams: "Upstreams",
      rerouting_off: "Rerouting off",
      checking: "Checking",
      healthy: "Healthy",
      unhealthy: "Unhealthy: rerouting paused",
      block_active: "Block active",
      no_block: "No block",
      unavailable: "Unavailable",
      not_configured: "Not configured",
      on: "On",
      off: "Off"
    },
    kpi: {
      queries: "Queries",
      queries_caption: "{n} per minute",
      queries_help: "DNS queries answered in the selected period.",
      cache: "Cache hits",
      cache_caption: "{n} answered from cache",
      cache_help: "Share of queries answered from dienes' cache, the fastest path.",
      latency: "Mean latency",
      latency_caption: "p95 {value}",
      latency_help:
        "Time from receiving a query to sending its answer, inside dienes. p95 is estimated from histogram buckets.",
      changed: "Answers changed",
      changed_caption: "{rerouted} rerouted · {substituted} substituted · {filtered} filtered",
      changed_help:
        "Answers the policy rewrote because addresses were blocked: rerouted to the proxy, substituted or filtered.",
      tunnels: "Tunnels",
      tunnels_caption: "{rejected} rejected · {open} open now",
      tunnels_help: "Connections to rerouted domains carried through the proxy by the forwarder.",
      traffic: "Proxied traffic",
      traffic_help: "Bytes the tunnels carried in the period, including those still open.",
      probes: "Probes",
      probes_caption: "{blocked} blocked · {reachable} reachable · {down} down",
      probes_help: "TCP connection tests to candidate addresses, by verdict.",
      failures: "Upstream failures",
      failures_caption: "{stale} served stale · {failed} failed",
      failures_help: "Queries no DoH upstream could answer."
    },
    charts: {
      paths: "Queries by path",
      decisions: "Answers changed by the policy",
      latency: "Latency",
      mean: "Mean",
      traffic: "Proxied traffic",
      other: "Other"
    },
    tops_off_title: "Top lists are off",
    tops_off:
      "Lists of the most queried domains and clients need the query log, which is off by default because DNS queries are private. Enable it with <code>query_log = true</code> in the <code>[web]</code> section.",
    tops_window: "Top lists only cover the last {time}: they keep at most 24 h.",
    top_domains: "Top domains",
    top_changed: "Top changed domains",
    top_clients: "Top clients",
    record_types: "Record types"
  },
  queries: {
    title: "Queries",
    subtitle: "Every answered query, newest first. Expand a row to see the path it took through dienes.",
    off_title: "The query log is off",
    off: "dienes does not keep DNS queries unless asked to, because they are private. Enable it with <code>query_log = true</code> in the <code>[web]</code> section; the last <code>query_log_capacity</code> queries are kept in memory or, with <code>[storage]</code>, in the database for <code>retention</code>.",
    load_error: "Cannot load the queries",
    search: "Domain or client",
    decision: "Decision",
    path: "Path",
    type: "Type",
    count: "{n} queries",
    columns: {
      time: "Time",
      client: "Client",
      name: "Name",
      type: "Type",
      path: "Path",
      decision: "Decision",
      answer: "Answer",
      elapsed: "Time taken"
    },
    no_records: "no records"
  },
  flow: {
    received: "Received over {transport} from {client}.",
    unparsed: "(unparsed query)",
    local_title: "Answered by dienes itself",
    local: "Malformed query, unsupported opcode or the Firefox DoH canary: nothing to resolve.",
    cache_title: "Cache hit",
    cache:
      "The answer was in dienes' cache: served at once, with its remaining TTL. The policy decision below was taken when it was cached.",
    miss_title: "Cache miss",
    miss: "Not cached, or expired.",
    upstream_title: "Resolved by {upstream}",
    upstream: "Over DoH, racing every upstream; this one answered first.",
    kept_title: "Upstream answer reused",
    kept: "The upstream answer is kept for its real TTL, so the policy was applied to it again without asking an upstream.",
    stale_title: "Upstreams failed",
    stale: "No upstream answered in time: the last known answer was served with a short TTL (serve-stale, RFC 8767).",
    failed_title: "Upstreams failed",
    failed: "No upstream answered and there was no previous answer: SERVFAIL.",
    policy_title: "Policy: {decision}",
    cause: "Decided from {cause}.",
    configured:
      "The name (or a CNAME target) is in the configured domains, so its addresses are always checked, or it is always rerouted if marked so.",
    ttl_cap: "TTL capped at {ttl} s so the decision is revisited soon.",
    answered_title: "Answered {rcode}",
    served: "Served: {answer}.",
    no_a: "no A records",
    rerouted:
      " Connections to this name now reach dienes' forwarder, which tunnels them through the proxy (see Rerouting).",
    in_dienes: "{time} in dienes"
  },
  routing: {
    title: "Rerouting",
    subtitle: "Domains answered with dienes' address, and the connections its forwarder tunnelled through the proxy.",
    load_error: "Cannot load the routes",
    off: "Set <code>answer_ip</code> in <code>[reroute]</code> and <code>address</code> in <code>[proxy]</code> to reroute blocked domains.",
    routes: "Route table",
    domain: "Domain",
    routes_help:
      "The forwarder only accepts these names, and connects to their real addresses through the proxy. A route lasts a while after its last rerouted answer, since clients keep answers cached.",
    open: "Open tunnels",
    recent: "Recent connections",
    columns: {
      domain: "Domain",
      addresses: "Real addresses",
      expires: "Expires in",
      started: "Started",
      client: "Client",
      protocol: "Protocol",
      target: "Target",
      open_for: "Open for",
      result: "Result",
      traffic: "Traffic"
    },
    closed_after: "Closed after {time}"
  },
  detector: {
    title: "Detector",
    subtitle: "What dienes knows about blocked addresses: block feeds, the proxy and the cached probe verdicts.",
    load_error: "Cannot load the detector state",
    off: "Nothing is probed while <code>answer_ip</code> is unset in <code>[reroute]</code>.",
    proxy: "Proxy",
    proxy_help: "Health of the CONNECT proxy, checked periodically. While it fails, nothing is rerouted.",
    checking: "Checking",
    healthy: "Healthy",
    unhealthy: "Unhealthy",
    cached: "cached verdicts",
    blocked: "Blocked addresses",
    blocked_help:
      "Addresses unreachable from the ISP connection but reachable through the proxy, or unreachable while the proxy cannot confirm it.",
    reachable: "Reachable addresses",
    reachable_help: "Candidate addresses that answered a direct TCP connection.",
    down: "Down addresses",
    down_help:
      "Unreachable directly and through the proxy: the server itself is down, so rerouting would not help.",
    feeds: "Block feeds",
    no_feeds: "No feed configured",
    verdicts: "Probe verdicts",
    all: "All",
    address: "Address",
    columns: {
      list: "List",
      type: "Type",
      state: "State",
      entries: "Entries",
      fetched: "Fetched",
      error: "Last error",
      address: "Address",
      verdict: "Verdict",
      probed: "Probed",
      expires: "Expires in"
    },
    ips: "IPs",
    domains: "Domains",
    up_to_date: "Up to date",
    never: "Never fetched",
    out_of_date: "Out of date",
    verdict: { blocked: "Blocked", reachable: "Reachable", down: "Down" }
  },
  config: {
    title: "Configuration",
    subtitle:
      "The configuration file. Once saved, dienes applies it by restarting its listeners: the cache and the routes start empty, and so do the history and the probe verdicts without [storage].",
    load_error: "Cannot load the configuration",
    no_file_title: "No configuration file",
    no_file: "dienes was started with the defaults. Start it with <code>--config PATH</code> or <code>DIENES_CONFIG</code> to edit the configuration here.",
    read_only_title: "Read-only file",
    read_only: "dienes cannot write this file (a read-only mount, such as a Kubernetes ConfigMap). Changes made to it outside dienes are still applied.",
    not_applied: "The file is not applied: dienes runs the previous configuration",
    applying: "Applying the file…",
    applied: "Applied",
    unsaved: "Unsaved changes",
    help: "Every option, with its default value, is in <code>config.example.toml</code>. Secrets come from environment variables, never from this file.",
    validate: "Validate",
    valid: "The configuration is valid",
    save: "Save and apply",
    discard: "Discard changes",
    saved: "Configuration applied",
    apply_failed: "The configuration was saved but cannot be applied",
    apply_slow: "The configuration was saved but is taking long to apply"
  },
  backup: {
    title: "Backup",
    subtitle: "The database that keeps the history and the probe verdicts across restarts.",
    load_error: "Cannot load the storage state",
    off_title: "Storage is off",
    off: "Everything is kept in memory and lost on restart. Set <code>path</code> in <code>[storage]</code> to keep it in a SQLite file.",
    database: "Database",
    size: "Size on disk",
    retention: "Queries, connections and statistics kept",
    retention_value: "{days} days",
    export: "Export",
    export_help: "Downloads a copy of the whole database: query log, connections, time series and verdicts.",
    download: "Download backup",
    import: "Import",
    import_help: "Replaces every stored row with those of a backup exported by dienes. What is stored now is lost.",
    choose: "Choose a backup…",
    confirm: "Replace all stored data with {file}?",
    replace: "Replace",
    imported: "Backup imported",
    import_error: "Cannot import the backup: {error}",
    prune: "Prune",
    prune_help: "Deletes now what is past the retention, without waiting for the hourly pass, and gives the free space back to the disk.",
    prune_now: "Prune now",
    pruned: "Database pruned: {size} on disk",
    prune_error: "Cannot prune the database: {error}"
  },
  paths: {
    cache: { label: "Cache", help: "Answered from dienes' cache, without waiting for anything." },
    resolved: {
      label: "Resolved",
      help: "Not cached (or expired): resolved now, through a DoH upstream or from the kept upstream answer."
    },
    stale: {
      label: "Stale",
      help: "The upstreams failed: the last known answer was served with a short TTL (RFC 8767)."
    },
    failed: { label: "Failed", help: "Nothing could be resolved: SERVFAIL." },
    local: {
      label: "Local",
      help: "Answered by dienes itself: malformed queries, unsupported opcodes or the Firefox DoH canary."
    }
  },
  decisions: {
    untouched: {
      label: "Untouched",
      help: "No candidate address (or a record type the policy ignores): served as the upstream sent it."
    },
    kept: {
      label: "Kept",
      help: "Its addresses could be blocked, but every one was reachable (or down anyway): served as is, with a short TTL."
    },
    filtered: { label: "Filtered", help: "Some addresses were blocked and removed; the reachable ones were served." },
    substituted: {
      label: "Substituted",
      help: "Every address was blocked: a reachable substitute of their range was served instead, without the proxy."
    },
    rerouted: {
      label: "Rerouted",
      help: "Every address was blocked, or the name is listed by a domain feed: the answer points at dienes, whose forwarder tunnels the traffic through the proxy."
    },
    proxy_down: {
      label: "Proxy down",
      help: "It would have been rerouted, but the proxy is unhealthy: the real (blocked) addresses were served."
    },
    suppressed: {
      label: "Suppressed",
      help: "AAAA/HTTPS/SVCB answer emptied because the A answer of the name was replaced."
    }
  },
  causes: {
    cached: "a cached probe verdict",
    probed: "a probe the query waited for",
    over_budget: "a probe that outlasted the budget, so the address counted as blocked",
    ip_feed: "a block feed listing the address",
    domain_feed: "a domain feed listing the name",
    domain_config: "a configured domain marked to be always rerouted"
  },
  reject: {
    busy: "Too many connections",
    handshake: "No TLS SNI or HTTP Host in time",
    not_rerouted: "Domain is not rerouted",
    proxy: "The proxy could not reach the destination"
  }
}
