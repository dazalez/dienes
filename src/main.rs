use std::path::PathBuf;

use anyhow::{Result, bail};
use tracing::info;
use tracing_subscriber::EnvFilter;

use dienes::config::Config;

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .init();

    let cfg = Config::load(config_path()?.as_deref())?;
    let server = dienes::bind(&cfg).await?;
    server.warm_up().await;

    tokio::select! {
        res = server.serve() => res?,
        () = shutdown_signal() => info!("shutdown signal received"),
    }
    Ok(())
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
