use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Result, bail};
use tracing::{info, warn};
use tracing_subscriber::EnvFilter;

use dienes::config::Config;
use dienes::reload::ConfigFile;
use dienes::server::Server;
use dienes::{Lasting, bind_with};

/// Time for the previous configuration to release its sockets: tasks still answering a query
/// keep the DNS socket open until they finish.
const REBIND_ATTEMPTS: u32 = 20;
const REBIND_DELAY: Duration = Duration::from_millis(250);

enum Stop {
    Reload(String, Box<Config>),
    Shutdown,
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .init();

    let (file, mut cfg) = match config_path()? {
        Some(path) => {
            let (file, cfg) = ConfigFile::load(path)?;
            (Some(Arc::new(file)), cfg)
        }
        None => (None, Config::default()),
    };
    let lasting = Lasting {
        config_file: file.clone(),
        sessions: Arc::default(),
    };
    let mut server = bind_with(&cfg, &lasting).await?;
    server.warm_up().await;

    loop {
        let stop = async {
            let changed = async {
                match &file {
                    Some(file) => file.changed().await,
                    None => std::future::pending().await,
                }
            };
            tokio::select! {
                (text, cfg) = changed => Stop::Reload(text, Box::new(cfg)),
                () = shutdown_signal() => Stop::Shutdown,
            }
        };
        let Stop::Reload(text, next) = server.serve_until(stop).await? else {
            info!("shutdown signal received");
            return Ok(());
        };
        let file = file.as_ref().expect("reloads need a file");
        info!(path = %file.path().display(), "configuration changed, applying it");
        server = match rebind(&next, &lasting).await {
            Ok(server) => {
                file.applied(text);
                cfg = *next;
                info!("configuration applied");
                server
            }
            Err(e) => {
                warn!(
                    error = format!("{e:#}"),
                    "cannot apply the configuration, keeping the previous one"
                );
                file.failed(&e);
                rebind(&cfg, &lasting).await?
            }
        };
        tokio::spawn(server.warm_up_task());
    }
}

async fn rebind(cfg: &Config, lasting: &Lasting) -> Result<Server> {
    let mut attempt = 1;
    loop {
        match bind_with(cfg, lasting).await {
            Err(e) if attempt < REBIND_ATTEMPTS && is_addr_in_use(&e) => {
                attempt += 1;
                tokio::time::sleep(REBIND_DELAY).await;
            }
            res => return res,
        }
    }
}

fn is_addr_in_use(e: &anyhow::Error) -> bool {
    e.chain().any(|cause| {
        cause
            .downcast_ref::<std::io::Error>()
            .is_some_and(|e| e.kind() == std::io::ErrorKind::AddrInUse)
    })
}

fn config_path() -> Result<Option<PathBuf>> {
    let mut args = std::env::args().skip(1);
    match (args.next().as_deref(), args.next()) {
        (None, _) => Ok(std::env::var_os("DIENES_CONFIG").map(PathBuf::from)),
        (Some("--config" | "-c"), Some(path)) => Ok(Some(PathBuf::from(path))),
        _ => bail!("usage: dienes [--config PATH]"),
    }
}

async fn shutdown_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        let mut term = signal(SignalKind::terminate()).expect("SIGTERM handler");
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {}
            _ = term.recv() => {}
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}
