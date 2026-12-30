//! Lossless CLI launch materialization shared with stored-definition compilation.

use std::io::Write;
use std::path::PathBuf;
use std::process::{Command, Stdio};

use uuid::Uuid;

use super::sandbox_models::SandboxRecord;
use crate::error::CordonError;

pub(super) fn build_launch(
    record: &SandboxRecord,
    snapshot: Option<&str>,
) -> Result<(Command, Option<PathBuf>), CordonError> {
    let mut cfg = super::configuration::effective(record)?;
    if snapshot.is_some() {
        cfg.command = vec!["/bin/true".to_owned()];
    }
    // JSON is the complete serde representation. The legacy TOML/Cordonfile writers
    // cannot represent every policy field and must never be used for job materialization.
    let content = serde_json::to_string(&cfg)?;
    let dir = std::env::temp_dir().join("cordon-jobs");
    std::fs::create_dir_all(&dir)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let metadata = std::fs::symlink_metadata(&dir)?;
        if !metadata.is_dir() || metadata.uid() != nix::unistd::geteuid().as_raw() {
            return Err(CordonError::InvalidInput(
                "unsafe job configuration directory".to_owned(),
            ));
        }
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700))?;
    }
    let config_path = dir.join(format!("{}.json", Uuid::new_v4()));
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(&config_path)?;
    if let Err(err) = file.write_all(content.as_bytes()) {
        let _ = std::fs::remove_file(&config_path);
        return Err(err.into());
    }
    let mut command = Command::new(std::env::current_exe()?);
    command.arg("run").arg("--config").arg(&config_path);
    if let Some(name) = snapshot {
        command
            .arg("-e")
            .arg(format!("CORDON_VM_SNAPSHOT_CREATE={name}"));
    }
    command.arg("--").args(&cfg.command);
    command
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    Ok((command, Some(config_path)))
}
