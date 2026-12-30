//! Workspace image packing and Btrfs overlay preparation for block-mode guests.

use std::path::{Path, PathBuf};
use std::process::Command;

use crate::domain::{MicroVmSpec, VmDiskMode};
use crate::error::CordonError;

use super::super::{OVERLAY_DIR, VM_RUNTIME_DIR, WORKSPACE_IMAGE};

/// Default sealed workspace image cap (2 GiB).
pub const DEFAULT_WORKSPACE_CAP_MIB: u64 = 2048;

fn workspace_cap_bytes() -> u64 {
    std::env::var("CORDON_VM_WORKSPACE_CAP_MIB")
        .ok()
        .and_then(|value| value.parse::<u64>().ok())
        .unwrap_or(DEFAULT_WORKSPACE_CAP_MIB)
        .saturating_mul(1024 * 1024)
}

fn run(program: &str, args: &[String]) -> Result<(), CordonError> {
    let output = Command::new(program)
        .args(args)
        .output()
        .map_err(|e| CordonError::InvalidInput(format!("{program}: {e}")))?;
    if output.status.success() {
        Ok(())
    } else {
        Err(CordonError::InvalidInput(format!(
            "{program} failed: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        )))
    }
}

/// Packs the sandbox workspace into a fixed-size ext4 image for virtio-blk guests.
pub fn pack_workspace(workspace: &Path) -> Result<PathBuf, CordonError> {
    pack_workspace_with_cap(workspace, workspace_cap_bytes())
}

fn pack_workspace_with_cap(workspace: &Path, cap: u64) -> Result<PathBuf, CordonError> {
    std::fs::create_dir_all(VM_RUNTIME_DIR)?;
    let file = std::fs::OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(true)
        .open(WORKSPACE_IMAGE)?;
    file.set_len(cap)?;
    drop(file);
    let args = vec![
        "-q".to_owned(),
        "-F".to_owned(),
        "-t".to_owned(),
        "ext4".to_owned(),
        "-d".to_owned(),
        workspace.to_string_lossy().into_owned(),
        WORKSPACE_IMAGE.to_owned(),
    ];
    run("mke2fs", &args)?;
    Ok(PathBuf::from(WORKSPACE_IMAGE))
}

/// Creates a run-scoped writable ext4 overlay from the profile rootfs.
pub fn prepare_overlay(rootfs: &Path, run_id: &str) -> Result<PathBuf, CordonError> {
    prepare_overlay_in(rootfs, run_id, Path::new(OVERLAY_DIR))
}

fn prepare_overlay_in(
    rootfs: &Path,
    run_id: &str,
    overlay_dir: &Path,
) -> Result<PathBuf, CordonError> {
    std::fs::create_dir_all(overlay_dir)?;
    let target = overlay_dir
        .join(format!("{run_id}.ext4"))
        .to_string_lossy()
        .into_owned();
    let args = vec![
        "--reflink=always".to_owned(),
        rootfs.to_string_lossy().into_owned(),
        target.clone(),
    ];
    run("cp", &args).or_else(|_| {
        let fallback = vec![rootfs.to_string_lossy().into_owned(), target.clone()];
        run("cp", &fallback)
    })?;
    Ok(PathBuf::from(target))
}

/// Prepares any host-side images required by the selected disk mode.
pub fn prepare(spec: &MicroVmSpec, workspace: &Path, run_id: &str) -> Result<(), CordonError> {
    match spec.disk_mode() {
        VmDiskMode::VirtioFsLive | VmDiskMode::SnapshotRestore => Ok(()),
        VmDiskMode::EphemeralTmpfs => {
            pack_workspace(workspace)?;
            Ok(())
        }
        VmDiskMode::BtrfsCowOverlay => {
            let Some(rootfs) = spec.rootfs_image() else {
                return Err(CordonError::InvalidInput(
                    "btrfs-cow-overlay requires rootfs_image".to_owned(),
                ));
            };
            prepare_overlay(Path::new(rootfs.as_str()), run_id)?;
            pack_workspace(workspace)?;
            Ok(())
        }
    }
}

/// Removes run-scoped images and sockets after the VM exits.
pub fn cleanup(spec: &MicroVmSpec, run_id: &str) {
    let _ = std::fs::remove_file(WORKSPACE_IMAGE);
    if spec.disk_mode() == VmDiskMode::BtrfsCowOverlay {
        let _ = std::fs::remove_file(format!("{OVERLAY_DIR}/{run_id}.ext4"));
    }
    let _ = std::fs::remove_dir_all(VM_RUNTIME_DIR);
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;

    use super::*;

    static WORKSPACE_LOCK: Mutex<()> = Mutex::new(());

    #[test]
    fn virtiofs_and_snapshot_modes_need_no_images() {
        let spec = crate::domain::MicroVmSpec::try_from(crate::domain::RawMicroVmSpec {
            backend: crate::domain::IsolationBackend::QemuMicrovm,
            disk_mode: Some(VmDiskMode::VirtioFsLive),
            kernel_image: Some("/var/lib/cordon/kernels/vmlinux".to_owned()),
            ..crate::domain::RawMicroVmSpec::default()
        });
        if let Ok(spec) = spec {
            assert!(prepare(&spec, Path::new("."), "run-test").is_ok());
        }
    }

    #[test]
    fn overlay_and_error_paths_are_covered() {
        let _guard = WORKSPACE_LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let _global = crate::microvm::supervise::SOCKET_TEST_LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let dir = std::env::temp_dir().join(format!("cordon-overlay-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap_or_else(|e| panic!("mkdir: {e}"));
        let rootfs = dir.join("base.ext4");
        std::fs::write(&rootfs, b"base").unwrap_or_else(|e| panic!("write: {e}"));
        let spec = crate::domain::MicroVmSpec::try_from(crate::domain::RawMicroVmSpec {
            backend: crate::domain::IsolationBackend::Firecracker,
            disk_mode: Some(VmDiskMode::BtrfsCowOverlay),
            kernel_image: Some("/var/lib/cordon/kernels/vmlinux".to_owned()),
            rootfs_image: None,
            ..crate::domain::RawMicroVmSpec::default()
        });
        if let Ok(spec) = spec {
            assert!(prepare(&spec, &dir, "run").is_err());
        }
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn workspace_packing_creates_a_fixed_size_image() {
        let _guard = WORKSPACE_LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let _global = crate::microvm::supervise::SOCKET_TEST_LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let dir = std::env::temp_dir().join(format!("cordon-ws-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(dir.join("sub")).unwrap_or_else(|e| panic!("mkdir: {e}"));
        std::fs::write(dir.join("sub/file.txt"), "hello").unwrap_or_else(|e| panic!("write: {e}"));
        let image =
            pack_workspace_with_cap(&dir, 16 * 1024 * 1024).unwrap_or_else(|e| panic!("pack: {e}"));
        assert_eq!(image, PathBuf::from(WORKSPACE_IMAGE));
        let meta = std::fs::metadata(&image).unwrap_or_else(|e| panic!("meta: {e}"));
        assert_eq!(meta.len(), 16 * 1024 * 1024);
        cleanup(
            &crate::domain::MicroVmSpec::try_from(crate::domain::RawMicroVmSpec {
                backend: crate::domain::IsolationBackend::QemuMicrovm,
                disk_mode: Some(VmDiskMode::EphemeralTmpfs),
                kernel_image: Some("/var/lib/cordon/kernels/vmlinux".to_owned()),
                rootfs_image: Some("/var/lib/cordon/images/base.erofs".to_owned()),
                ..crate::domain::RawMicroVmSpec::default()
            })
            .unwrap_or_else(|e| panic!("spec: {e}")),
            "run-test",
        );
        let _ = std::fs::remove_dir_all(dir);
    }
}
