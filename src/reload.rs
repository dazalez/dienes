//! The configuration file: watched for changes, written by the admin UI, and the outcome of the
//! last attempt to apply it.

use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::Duration;

use anyhow::{Context, Result};
use serde::Serialize;
use tokio::sync::Notify;
use tracing::warn;

use crate::config::Config;

const POLL: Duration = Duration::from_secs(2);

pub struct ConfigFile {
    path: PathBuf,
    /// Held while the UI writes the file and while the watcher reads it, so the watcher never
    /// reads a half-written file. The file is rewritten in place: a bind-mounted file cannot be
    /// replaced by a rename.
    io: tokio::sync::Mutex<()>,
    state: Mutex<State>,
    written: Notify,
}

#[derive(Default)]
struct State {
    applied: String,
    /// The last text the watcher looked at, applied or not.
    seen: String,
    error: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct FileStatus {
    pub path: PathBuf,
    pub text: String,
    pub writable: bool,
    /// Whether the running configuration is the one in the file.
    pub applied: bool,
    /// Why the file's current content is not running.
    pub error: Option<String>,
}

impl ConfigFile {
    /// Reads and parses the file as it is now, and takes it as the running configuration.
    pub fn load(path: PathBuf) -> Result<(Self, Config)> {
        let text = read(&path)?;
        let config = parse(&text).with_context(|| format!("in {}", path.display()))?;
        let file = Self {
            path,
            io: tokio::sync::Mutex::new(()),
            state: Mutex::new(State {
                applied: text.clone(),
                seen: text,
                error: None,
            }),
            written: Notify::new(),
        };
        Ok((file, config))
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Waits until the file holds a valid configuration other than the running one. An invalid
    /// one is recorded as the error and skipped.
    pub async fn changed(&self) -> (String, Config) {
        loop {
            tokio::select! {
                () = tokio::time::sleep(POLL) => {}
                () = self.written.notified() => {}
            }
            let text = {
                let _io = self.io.lock().await;
                match read(&self.path) {
                    Ok(text) => text,
                    Err(e) => {
                        self.state.lock().unwrap().error = Some(format!("{e:#}"));
                        continue;
                    }
                }
            };
            let mut state = self.state.lock().unwrap();
            if text == state.seen {
                continue;
            }
            state.seen = text.clone();
            if text == state.applied {
                state.error = None;
                continue;
            }
            match parse(&text) {
                Ok(config) => {
                    state.error = None;
                    return (text, config);
                }
                Err(e) => {
                    warn!(
                        error = format!("{e:#}"),
                        "the configuration file is not valid, ignoring it"
                    );
                    state.error = Some(format!("{e:#}"));
                }
            }
        }
    }

    pub fn applied(&self, text: String) {
        let mut state = self.state.lock().unwrap();
        state.applied = text;
        state.error = None;
    }

    pub fn failed(&self, error: &anyhow::Error) {
        self.state.lock().unwrap().error = Some(format!("{error:#}"));
    }

    pub async fn status(&self) -> Result<FileStatus> {
        let text = {
            let _io = self.io.lock().await;
            read(&self.path)?
        };
        let state = self.state.lock().unwrap();
        Ok(FileStatus {
            path: self.path.clone(),
            writable: std::fs::OpenOptions::new()
                .write(true)
                .open(&self.path)
                .is_ok(),
            applied: text == state.applied,
            error: (text == state.seen).then(|| state.error.clone()).flatten(),
            text,
        })
    }

    /// Writes `text` if it is a valid configuration, and has the watcher look at it right away.
    pub async fn write(&self, text: &str) -> Result<()> {
        parse(text)?;
        {
            let _io = self.io.lock().await;
            let mut file = std::fs::OpenOptions::new()
                .write(true)
                .truncate(true)
                .open(&self.path)
                .with_context(|| format!("cannot write {}", self.path.display()))?;
            file.write_all(text.as_bytes())?;
            file.sync_all()?;
        }
        self.written.notify_one();
        Ok(())
    }
}

pub fn parse(text: &str) -> Result<Config> {
    toml::from_str(text).context("invalid configuration")
}

fn read(path: &Path) -> Result<String> {
    std::fs::read_to_string(path).with_context(|| format!("cannot read {}", path.display()))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_file(name: &str, text: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("dienes-reload-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join(name);
        std::fs::write(&path, text).unwrap();
        path
    }

    async fn next(file: &ConfigFile) -> Option<(String, Config)> {
        tokio::time::timeout(Duration::from_secs(5), file.changed())
            .await
            .ok()
    }

    #[tokio::test]
    async fn a_written_configuration_is_picked_up_at_once() {
        let path = temp_file("written.toml", "[server]\nudp_workers = 2\n");
        let (file, cfg) = ConfigFile::load(path).unwrap();
        assert_eq!(cfg.server.udp_workers, 2);
        assert!(file.status().await.unwrap().applied);

        let text = "[server]\nudp_workers = 3\n";
        file.write(text).await.unwrap();
        let status = file.status().await.unwrap();
        assert!(!status.applied && status.writable && status.error.is_none());

        let (seen, cfg) = next(&file).await.expect("the change is seen");
        assert_eq!((seen.as_str(), cfg.server.udp_workers), (text, 3));
        file.applied(seen);
        assert!(file.status().await.unwrap().applied);
    }

    #[tokio::test]
    async fn an_invalid_configuration_is_never_written() {
        let path = temp_file("refused.toml", "");
        let (file, _) = ConfigFile::load(path.clone()).unwrap();
        assert!(file.write("[server]\nlisten_typo = 1\n").await.is_err());
        assert_eq!(std::fs::read_to_string(path).unwrap(), "");
    }

    #[tokio::test]
    async fn an_invalid_edit_is_reported_and_skipped() {
        let path = temp_file("edited.toml", "");
        let (file, _) = ConfigFile::load(path.clone()).unwrap();
        std::fs::write(&path, "[server\n").unwrap();
        assert!(
            tokio::time::timeout(POLL * 2, file.changed())
                .await
                .is_err()
        );
        let status = file.status().await.unwrap();
        assert!(!status.applied && status.error.is_some());

        std::fs::write(&path, "[cache]\nmax_entries = 10\n").unwrap();
        let (_, cfg) = next(&file).await.expect("the fixed file is seen");
        assert_eq!(cfg.cache.max_entries, 10);
        assert!(file.status().await.unwrap().error.is_none());
    }

    #[tokio::test]
    async fn a_failed_apply_is_reported_until_the_file_changes() {
        let path = temp_file("failed.toml", "");
        let (file, _) = ConfigFile::load(path).unwrap();
        file.write("[server]\nudp_workers = 9\n").await.unwrap();
        next(&file).await.unwrap();
        file.failed(&anyhow::anyhow!("cannot listen"));
        let status = file.status().await.unwrap();
        assert_eq!(status.error.as_deref(), Some("cannot listen"));

        file.write("").await.unwrap();
        let status = file.status().await.unwrap();
        assert!(status.applied && status.error.is_none());
    }
}
