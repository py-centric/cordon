//! Private, atomic settings storage without predictable temporary-file writes.

use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use super::{SETTINGS_VERSION, WorkbenchSettings};

static NEXT_TEMP: AtomicU64 = AtomicU64::new(0);

pub(super) fn load(path: &Path) -> Option<WorkbenchSettings> {
    let metadata = fs::symlink_metadata(path).ok()?;
    if !metadata.is_file() || metadata.len() > 1_048_576 {
        return None;
    }
    let settings: WorkbenchSettings = serde_json::from_str(&fs::read_to_string(path).ok()?).ok()?;
    (settings.version == SETTINGS_VERSION).then(|| settings.normalized())
}

struct Temporary(PathBuf);

impl Drop for Temporary {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}

pub(super) fn save(settings: &WorkbenchSettings, path: &Path) -> io::Result<()> {
    if settings.version != SETTINGS_VERSION {
        return Err(io::Error::other("unsupported settings version"));
    }
    // Renaming over a symlink never follows its target. Reject it explicitly too.
    if let Ok(metadata) = fs::symlink_metadata(path)
        && !metadata.is_file()
    {
        return Err(io::Error::other(
            "settings destination is not a regular file",
        ));
    }
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let mut directory = fs::DirBuilder::new();
    directory.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        directory.mode(0o700);
    }
    directory.create(parent)?;
    let body = serde_json::to_vec_pretty(&settings.clone().normalized())?;
    let (temporary, mut file) = create_temporary(parent)?;
    file.write_all(&body)?;
    file.sync_all()?;
    drop(file);
    fs::rename(&temporary.0, path)?;
    fs::File::open(parent)?.sync_all()?;
    Ok(())
}

fn create_temporary(parent: &Path) -> io::Result<(Temporary, fs::File)> {
    for _ in 0..32 {
        let counter = NEXT_TEMP.fetch_add(1, Ordering::Relaxed);
        let path = parent.join(format!(
            ".cordon-settings-{}-{counter}.tmp",
            std::process::id()
        ));
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        match options.open(&path) {
            Ok(file) => return Ok((Temporary(path), file)),
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
            Err(error) => return Err(error),
        }
    }
    Err(io::Error::other("settings temporary-file collision limit"))
}
