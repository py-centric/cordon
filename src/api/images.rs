//! MicroVM image inventory for the control plane and desktop client.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::domain::VmImageKind;
use crate::error::CordonError;

/// One discoverable kernel or rootfs image.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImageInfo {
    /// `kernel` or `rootfs`.
    pub kind: String,
    /// Absolute image path.
    pub path: String,
    /// File name.
    pub name: String,
    /// File size in bytes.
    pub size_bytes: u64,
}

/// Lists images under the system and per-user allowlisted roots.
pub fn list() -> Result<Vec<ImageInfo>, CordonError> {
    let mut roots = Vec::new();
    for kind in [VmImageKind::Kernel, VmImageKind::Rootfs] {
        roots.extend(
            kind.system_roots()
                .iter()
                .map(|root| (PathBuf::from(root), kind)),
        );
        if let Ok(home) = std::env::var("HOME") {
            roots.push((PathBuf::from(home).join(kind.user_root()), kind));
        }
    }
    list_in(&roots)
}

/// Lists images under explicit `(root, kind)` pairs (testable seam).
pub fn list_in(roots: &[(PathBuf, VmImageKind)]) -> Result<Vec<ImageInfo>, CordonError> {
    let mut seen = BTreeSet::new();
    let mut images = Vec::new();
    for (root, kind) in roots {
        let entries = match std::fs::read_dir(root) {
            Ok(entries) => entries,
            Err(err)
                if matches!(
                    err.kind(),
                    std::io::ErrorKind::NotFound | std::io::ErrorKind::PermissionDenied
                ) =>
            {
                continue;
            }
            Err(err) => return Err(err.into()),
        };
        for entry in entries {
            let entry = entry?;
            let path = entry.path();
            let Ok(metadata) = entry.metadata() else {
                continue;
            };
            if !metadata.is_file() {
                continue;
            }
            let canonical = std::fs::canonicalize(&path).unwrap_or_else(|_| path.clone());
            if !seen.insert(canonical.clone()) {
                continue;
            }
            let Some(name) = path.file_name().and_then(|name| name.to_str()) else {
                continue;
            };
            images.push(ImageInfo {
                kind: match kind {
                    VmImageKind::Kernel => "kernel",
                    VmImageKind::Rootfs => "rootfs",
                }
                .to_owned(),
                path: canonical.to_string_lossy().into_owned(),
                name: name.to_owned(),
                size_bytes: metadata.len(),
            });
        }
    }
    images.sort_by(|left, right| left.kind.cmp(&right.kind).then(left.name.cmp(&right.name)));
    Ok(images)
}

/// Convenience wrapper used by tests and callers with a single root.
pub fn list_root(root: &Path, kind: VmImageKind) -> Result<Vec<ImageInfo>, CordonError> {
    list_in(&[(root.to_path_buf(), kind)])
}

#[cfg(test)]
#[path = "images_tests.rs"]
mod tests;
