//! `0600` temp spool files, tracked so every file is deleted on eviction,
//! failure and at exit.

use std::collections::HashSet;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

static TEMPORARY: Mutex<Option<HashSet<PathBuf>>> = Mutex::new(None);

/// Serializes tests that create or clean up temp files.
#[cfg(test)]
pub static TEST_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

fn register(path: &Path) {
    TEMPORARY
        .lock()
        .expect("temp lock")
        .get_or_insert_with(HashSet::new)
        .insert(path.to_path_buf());
}

/// Deletes a tracked file (eviction, failure or last reader).
pub fn remove(path: &Path) {
    let _ = std::fs::remove_file(path);
    if let Some(set) = TEMPORARY.lock().expect("temp lock").as_mut() {
        set.remove(path);
    }
}

/// Deletes every temp file still tracked (shutdown and exit).
pub fn cleanup_temporary_files() {
    let paths: Vec<PathBuf> = TEMPORARY
        .lock()
        .expect("temp lock")
        .take()
        .unwrap_or_default()
        .into_iter()
        .collect();
    for path in paths {
        let _ = std::fs::remove_file(path);
    }
}

/// How many temp files exist (tests).
pub fn tracked() -> usize {
    TEMPORARY
        .lock()
        .expect("temp lock")
        .as_ref()
        .map_or(0, HashSet::len)
}

/// A spool file deleted on drop unless [`TempFile::persist`] hands it to the cache.
#[derive(Debug)]
pub struct TempFile {
    path: PathBuf,
    keep: bool,
}

impl TempFile {
    /// `gaius-relay-resource-pack-<pid>-<uuid>.tmp` in the temp directory, mode `0600`.
    pub async fn create() -> io::Result<(Self, tokio::fs::File)> {
        let path = std::env::temp_dir().join(format!(
            "gaius-relay-resource-pack-{}-{}.tmp",
            std::process::id(),
            uuid::Uuid::new_v4()
        ));
        let mut options = tokio::fs::OpenOptions::new();
        options.read(true).write(true).create_new(true);
        #[cfg(unix)]
        options.mode(0o600);
        let file = options.open(&path).await?;
        register(&path);
        Ok((Self { path, keep: false }, file))
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Keeps the file; the cache now owns its deletion.
    pub fn persist(mut self) -> PathBuf {
        self.keep = true;
        self.path.clone()
    }
}

impl Drop for TempFile {
    fn drop(&mut self) {
        if !self.keep {
            remove(&self.path);
        }
    }
}
