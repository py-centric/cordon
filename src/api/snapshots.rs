//! Named Firecracker snapshot inventory for the control plane.

use std::path::{Path, PathBuf};

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::domain::SnapshotName;
use crate::error::CordonError;

/// Public snapshot inventory entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SnapshotInfo {
    /// Validated snapshot slug.
    pub name: String,
    /// Absolute snapshot directory.
    pub directory: String,
    /// Size of `vm.snap` in bytes.
    pub vm_state_bytes: u64,
    /// Size of `vm.mem` in bytes.
    pub memory_bytes: u64,
    /// Last modification timestamp, when available.
    pub modified_at: Option<String>,
}

/// Lists snapshots under the system snapshot root.
pub fn list() -> Result<Vec<SnapshotInfo>, CordonError> {
    list_in(Path::new(SnapshotName::ROOT))
}

/// Lists snapshots under an explicit root (testable seam).
pub fn list_in(root: &Path) -> Result<Vec<SnapshotInfo>, CordonError> {
    let entries = match std::fs::read_dir(root) {
        Ok(entries) => entries,
        Err(err)
            if matches!(
                err.kind(),
                std::io::ErrorKind::NotFound | std::io::ErrorKind::PermissionDenied
            ) =>
        {
            return Ok(Vec::new());
        }
        Err(err) => return Err(err.into()),
    };
    let mut snapshots = Vec::new();
    for entry in entries {
        let entry = entry?;
        if !entry.file_type()?.is_dir() {
            continue;
        }
        let Some(name) = entry.file_name().to_str().map(ToOwned::to_owned) else {
            continue;
        };
        if SnapshotName::new(&name).is_err() {
            continue;
        }
        let directory = entry.path();
        let vm_snap = directory.join("vm.snap");
        let vm_mem = directory.join("vm.mem");
        if !vm_snap.is_file() || !vm_mem.is_file() {
            continue;
        }
        let vm_state_bytes = std::fs::metadata(&vm_snap).map_or(0, |meta| meta.len());
        let memory_bytes = std::fs::metadata(&vm_mem).map_or(0, |meta| meta.len());
        let modified_at = std::fs::metadata(&directory)
            .and_then(|meta| meta.modified())
            .ok()
            .map(|time| {
                let datetime: DateTime<Utc> = time.into();
                datetime.to_rfc3339()
            });
        snapshots.push(SnapshotInfo {
            name,
            directory: directory.to_string_lossy().into_owned(),
            vm_state_bytes,
            memory_bytes,
            modified_at,
        });
    }
    snapshots.sort_by(|left, right| left.name.cmp(&right.name));
    Ok(snapshots)
}

/// Creates an empty snapshot directory, rejecting duplicates.
pub fn prepare(name: &str) -> Result<PathBuf, CordonError> {
    prepare_in(Path::new(SnapshotName::ROOT), name)
}

/// Creates an empty snapshot directory under an explicit root.
pub fn prepare_in(root: &Path, name: &str) -> Result<PathBuf, CordonError> {
    let snapshot = SnapshotName::new(name)?;
    let directory = root.join(snapshot.as_str());
    if directory.exists() {
        return Err(CordonError::InvalidInput(format!(
            "snapshot '{name}' already exists"
        )));
    }
    std::fs::create_dir_all(&directory)?;
    Ok(directory)
}

/// Deletes a named snapshot.
pub fn remove(name: &str) -> Result<(), CordonError> {
    remove_in(Path::new(SnapshotName::ROOT), name)
}

/// Deletes a named snapshot under an explicit root.
pub fn remove_in(root: &Path, name: &str) -> Result<(), CordonError> {
    let snapshot = SnapshotName::new(name)?;
    let directory = root.join(snapshot.as_str());
    if !directory.is_dir() {
        return Err(CordonError::InvalidInput(format!(
            "snapshot '{name}' not found"
        )));
    }
    std::fs::remove_dir_all(directory)?;
    Ok(())
}

#[cfg(test)]
#[path = "snapshots_tests.rs"]
mod tests;
