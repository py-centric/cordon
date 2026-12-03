//! Thread-safe sandbox persistence store.

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use super::SandboxRecord;
use crate::error::CordonError;

/// Thread-safe sandbox store with optional atomic JSON persistence.
#[derive(Debug, Clone)]
pub struct SandboxStore {
    records: Arc<Mutex<Vec<SandboxRecord>>>,
    path: Option<PathBuf>,
}

impl Default for SandboxStore {
    fn default() -> Self {
        Self::in_memory()
    }
}

impl SandboxStore {
    /// Creates an in-memory store (used by tests and ephemeral control planes).
    #[must_use]
    pub fn in_memory() -> Self {
        Self {
            records: Arc::new(Mutex::new(Vec::new())),
            path: None,
        }
    }

    /// Loads a store from an explicit JSON path.
    #[must_use]
    pub fn from_path(path: PathBuf) -> Self {
        let mut store = Self {
            records: Arc::new(Mutex::new(Vec::new())),
            path: Some(path),
        };
        store.reload();
        store
    }

    /// Loads a store from `$CORDON_STATE_DIR/sandboxes.json` or the user data directory.
    #[must_use]
    pub fn from_env() -> Self {
        let path = if let Ok(dir) = std::env::var("CORDON_STATE_DIR") {
            Some(PathBuf::from(dir).join("sandboxes.json"))
        } else if let Ok(data) = std::env::var("XDG_DATA_HOME") {
            Some(Path::new(&data).join("cordon/sandboxes.json"))
        } else {
            std::env::var("HOME")
                .ok()
                .map(|home| Path::new(&home).join(".local/share/cordon/sandboxes.json"))
        };
        let mut store = Self {
            records: Arc::new(Mutex::new(Vec::new())),
            path,
        };
        store.reload();
        store
    }

    pub(super) fn reload(&mut self) {
        let Some(path) = &self.path else {
            return;
        };
        let Ok(raw) = std::fs::read_to_string(path) else {
            return;
        };
        let Ok(records) = serde_json::from_str::<Vec<SandboxRecord>>(&raw) else {
            return;
        };
        if let Ok(mut guard) = self.records.lock() {
            *guard = records;
        }
    }

    pub(super) fn persist(&self, records: &[SandboxRecord]) -> Result<(), CordonError> {
        let Some(path) = &self.path else {
            return Ok(());
        };
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let tmp = path.with_extension("json.tmp");
        let body = serde_json::to_string_pretty(records)?;
        std::fs::write(&tmp, body)?;
        std::fs::rename(tmp, path)?;
        Ok(())
    }

    pub(super) fn with_records<T>(&self, f: impl FnOnce(&mut Vec<SandboxRecord>) -> T) -> T {
        let mut guard = self
            .records
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        f(&mut guard)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn missing_and_invalid_state_files_load_as_empty() {
        let dir = std::env::temp_dir().join(format!("cordon-store-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap_or_else(|e| panic!("mkdir: {e}"));
        let missing = SandboxStore::from_path(dir.join("missing.json"));
        assert_eq!(missing.with_records(|records| records.len()), 0);
        let invalid_path = dir.join("invalid.json");
        std::fs::write(&invalid_path, "not-json").unwrap_or_else(|e| panic!("write: {e}"));
        let invalid = SandboxStore::from_path(invalid_path);
        assert_eq!(invalid.with_records(|records| records.len()), 0);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn persistence_reports_unwritable_destinations() {
        let store = SandboxStore {
            records: Arc::new(Mutex::new(Vec::new())),
            path: Some(PathBuf::from("/dev/null/sandboxes.json")),
        };
        assert!(store.persist(&[]).is_err());
    }
}
