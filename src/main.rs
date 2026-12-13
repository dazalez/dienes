use std::path::PathBuf;
use std::sync::Arc;

use anyhow::{Result, bail};
use tracing::{info, warn};
use tracing_subscriber::EnvFilter;

use dienes::config::Config;
use dienes::reload::ConfigFile;
use dienes::{Lasting, bind_with};

enum Stop {
    Reload(String, Box<Config>),
    Shutdown,
}

/// Every configuration runs on a runtime of its own: dropping it stops whatever that
/// configuration started, so nothing from it outlives a reload.
fn main() -> Result<()> {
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
    let mut next = None;
    loop {
        let runtime = tokio::runtime::Runtime::new()?;
        let stop = runtime.block_on(run(&mut cfg, next.take(), &lasting));
        // Waits for the work that cannot be cancelled (a backup being written, for instance).
        drop(runtime);
        match stop? {
            Stop::Reload(text, cfg) => next = Some((text, cfg)),
            Stop::Shutdown => {
                info!("shutdown signal received");
                return Ok(());
            }
        }
    }
}

/// Starts `next`, or `cfg` when there is none or it cannot start, and serves it until the
/// configuration file changes or the process is asked to stop.
async fn run(
    cfg: &mut Config,
    next: Option<(String, Box<Config>)>,
    lasting: &Lasting,
) -> Result<Stop> {
    let file = lasting.config_file.as_deref();
    let server = match next {
        None => {
            let server = bind_with(cfg, lasting).await?;
            server.warm_up().await;
            server
        }
        Some((text, next)) => {
            let file = file.expect("reloads need a file");
            info!(path = %file.path().display(), "configuration changed, applying it");
            let server = match bind_with(&next, lasting).await {
                Ok(server) => {
                    file.applied(text);
                    *cfg = *next;
                    info!("configuration applied");
                    server
                }
                Err(e) => {
                    warn!(
                        error = format!("{e:#}"),
                        "cannot apply the configuration, keeping the previous one"
                    );
                    file.failed(&e);
                    bind_with(cfg, lasting).await?
                }
            };
            tokio::spawn(server.warm_up_task());
            server
        }
    };
    let stop = async {
        let changed = async {
            match file {
                Some(file) => file.changed().await,
                None => std::future::pending().await,
            }
        };
        tokio::select! {
            (text, cfg) = changed => Stop::Reload(text, Box::new(cfg)),
            () = shutdown_signal() => Stop::Shutdown,
        }
    };
    server.serve_until(stop).await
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
