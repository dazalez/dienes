//! DoH client (RFC 8484). Connections are kept alive so queries never pay for a TLS handshake.

use std::time::Duration;

use anyhow::{Context, Result, anyhow, bail};
use reqwest::header::{ACCEPT, CONTENT_TYPE};
use reqwest::{Client, Url};
use tokio::task::JoinSet;
use tracing::{debug, info, warn};

use crate::config::UpstreamConfig;
use crate::wire::{self, RCODE_REFUSED, RCODE_SERVFAIL};

const DNS_MESSAGE: &str = "application/dns-message";

struct Server {
    name: String,
    url: Url,
    client: Client,
}

pub struct Upstream {
    servers: Vec<Server>,
    timeout: Duration,
}

impl Upstream {
    pub fn new(cfg: &UpstreamConfig) -> Result<Self> {
        if cfg.servers.is_empty() {
            bail!("no upstream configured");
        }
        let servers = cfg
            .servers
            .iter()
            .map(|s| {
                let url = Url::parse(&s.url)
                    .with_context(|| format!("invalid upstream URL: {}", s.url))?;
                let host = url
                    .host_str()
                    .ok_or_else(|| anyhow!("URL without host: {}", s.url))?
                    .to_owned();
                let mut builder = Client::builder()
                    .https_only(true)
                    .http2_prior_knowledge()
                    .http2_keep_alive_interval(Duration::from_secs(15))
                    .http2_keep_alive_timeout(Duration::from_secs(5))
                    .http2_keep_alive_while_idle(true)
                    .pool_idle_timeout(None)
                    .tcp_nodelay(true)
                    .connect_timeout(Duration::from_millis(cfg.connect_timeout_ms))
                    .no_proxy();
                if !s.bootstrap.is_empty() {
                    builder = builder.resolve_to_addrs(&host, &s.bootstrap);
                }
                let client = builder.build().context("cannot build the DoH client")?;
                Ok(Server {
                    name: host,
                    url,
                    client,
                })
            })
            .collect::<Result<_>>()?;
        Ok(Self {
            servers,
            timeout: Duration::from_millis(cfg.timeout_ms),
        })
    }

    pub async fn warm_up(&self) {
        let root_ns = wire::upstream_query(&[0, 0, 2, 0, 1]);
        let mut set = JoinSet::new();
        for s in &self.servers {
            let (name, url, client, q) = (
                s.name.clone(),
                s.url.clone(),
                s.client.clone(),
                root_ns.clone(),
            );
            let timeout = self.timeout;
            set.spawn(async move {
                match tokio::time::timeout(timeout, send(&client, url, q)).await {
                    Ok(Ok(_)) => info!(upstream = %name, "upstream connection ready"),
                    Ok(Err(e)) => {
                        warn!(upstream = %name, error = %e, "upstream unavailable at startup")
                    }
                    Err(_) => warn!(upstream = %name, "upstream not responding at startup"),
                }
            });
        }
        set.join_all().await;
    }

    /// Host names of the servers, in the order `query` numbers them.
    pub fn names(&self) -> Vec<String> {
        self.servers.iter().map(|s| s.name.clone()).collect()
    }

    /// Returns the response and the index of the server that gave it.
    pub async fn query(&self, query: Vec<u8>) -> Result<(Vec<u8>, u8)> {
        let mut set = JoinSet::new();
        for (index, s) in self.servers.iter().enumerate() {
            let (name, url, client, q) = (
                s.name.clone(),
                s.url.clone(),
                s.client.clone(),
                query.clone(),
            );
            let index = u8::try_from(index).unwrap_or(u8::MAX);
            set.spawn(async move { (name, index, send(&client, url, q).await) });
        }

        let race = async {
            let mut fallback = None;
            let mut last_error = None;
            while let Some(joined) = set.join_next().await {
                let Ok((name, index, result)) = joined else {
                    continue;
                };
                match result {
                    Ok(resp) => {
                        let rcode = wire::rcode(&resp);
                        if rcode != RCODE_SERVFAIL && rcode != RCODE_REFUSED {
                            debug!(upstream = %name, "upstream response");
                            return Ok((resp, index));
                        }
                        fallback.get_or_insert((resp, index));
                    }
                    Err(e) => {
                        debug!(upstream = %name, error = %e, "upstream failure");
                        last_error = Some(e);
                    }
                }
            }
            fallback.ok_or_else(|| last_error.unwrap_or_else(|| anyhow!("no upstream answered")))
        };

        // On return, the JoinSet aborts any request still in flight.
        tokio::time::timeout(self.timeout, race)
            .await
            .map_err(|_| anyhow!("upstreams timed out"))?
    }
}

async fn send(client: &Client, url: Url, query: Vec<u8>) -> Result<Vec<u8>> {
    let resp = client
        .post(url)
        .header(CONTENT_TYPE, DNS_MESSAGE)
        .header(ACCEPT, DNS_MESSAGE)
        .body(query)
        .send()
        .await?
        .error_for_status()?;
    let body = resp.bytes().await?;
    if body.len() < wire::HEADER_LEN || body[2] & 0x80 == 0 || body[0..2] != [0, 0] {
        bail!("invalid DoH response");
    }
    Ok(body.to_vec())
}
