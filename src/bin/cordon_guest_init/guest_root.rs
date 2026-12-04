//! Guest root construction for block-device MicroVM disk modes.

use std::fs;

use nix::mount::{MntFlags, MsFlags, mount, umount2};
use nix::unistd::{chdir, pivot_root};

// The boot root is mounted read-only, so the overlay scaffolding lives on the writable
// /run tmpfs. After the switch a fresh /run is mounted and the scaffolding is hidden.
const LOWER_DIR: &str = "/run/cordon-bootstrap/lower";
const NEW_ROOT: &str = "/run/cordon-bootstrap/newroot";
const OVERLAY_DIR: &str = "/run/cordon-bootstrap/overlay";
const WORKSPACE_DEVICE: &str = "/dev/vdb";
const ROOT_DEVICE: &str = "/dev/vda";

/// Returns true when the guest boots from a virtio-blk root that needs remounting.
pub fn is_block(disk_mode: &str) -> bool {
    matches!(disk_mode, "ephemeral-tmpfs" | "btrfs-cow-overlay")
}

/// Prepares the guest root before the workload runs.
pub fn prepare(disk_mode: &str) -> Result<(), String> {
    match disk_mode {
        // virtio-fs-live and snapshot-restore keep the kernel-provided root. For
        // btrfs-cow-overlay the host already swapped the read-only base for a run-scoped
        // writable ext4 clone and the kernel mounted it read-write at `/`.
        "virtio-fs-live" | "snapshot-restore" | "btrfs-cow-overlay" => Ok(()),
        "ephemeral-tmpfs" => {
            make_private_root()?;
            fs::create_dir_all(LOWER_DIR).map_err(|e| format!("mkdir {LOWER_DIR}: {e}"))?;
            mount(
                Some(ROOT_DEVICE),
                LOWER_DIR,
                Some("ext4"),
                MsFlags::MS_RDONLY,
                None::<&str>,
            )
            .map_err(|e| format!("mount {ROOT_DEVICE}: {e}"))?;
            let upper = format!("{OVERLAY_DIR}/upper");
            let work = format!("{OVERLAY_DIR}/work");
            for dir in [NEW_ROOT.to_owned(), upper.clone(), work.clone()] {
                fs::create_dir_all(&dir).map_err(|e| format!("mkdir {dir}: {e}"))?;
            }
            let options = format!("lowerdir={LOWER_DIR},upperdir={upper},workdir={work}");
            mount(
                Some("overlay"),
                NEW_ROOT,
                Some("overlay"),
                MsFlags::empty(),
                Some(options.as_str()),
            )
            .map_err(|e| format!("mount overlay: {e}"))?;
            move_device_mount()?;
            switch_root()
        }
        other => Err(format!("unsupported cordon.disk_mode={other}")),
    }
}

/// Mounts the sealed workspace image at the workload's canonical path.
pub fn mount_workspace(cwd: &str) -> Result<(), String> {
    fs::create_dir_all(cwd).map_err(|e| format!("mkdir workspace {cwd}: {e}"))?;
    mount(
        Some(WORKSPACE_DEVICE),
        cwd,
        Some("ext4"),
        MsFlags::MS_RDONLY,
        None::<&str>,
    )
    .map_err(|e| format!("mount workspace {cwd}: {e}"))
}

/// Moves `/dev` into the new root before pivoting.
///
/// `devtmpfs` can only be instantiated once, and the kernel may already have mounted it
/// on `/dev`. Moving the existing mount keeps `/dev/vda`, `/dev/vdb`, and `/dev/vsock`
/// visible after the switch instead of trying to mount a second devtmpfs. The other
/// pseudo filesystems are mounted fresh on the new root after the switch.
fn move_device_mount() -> Result<(), String> {
    let destination = format!("{NEW_ROOT}/dev");
    fs::create_dir_all(&destination).map_err(|e| format!("mkdir {destination}: {e}"))?;
    mount(
        Some("/dev"),
        destination.as_str(),
        None::<&str>,
        MsFlags::MS_MOVE,
        None::<&str>,
    )
    .map_err(|e| format!("move /dev to {destination}: {e}"))
}

fn make_private_root() -> Result<(), String> {
    mount(
        None::<&str>,
        "/",
        None::<&str>,
        MsFlags::MS_REC | MsFlags::MS_PRIVATE,
        None::<&str>,
    )
    .map_err(|e| format!("make root private: {e}"))
}

fn switch_root() -> Result<(), String> {
    chdir(NEW_ROOT).map_err(|e| format!("chdir {NEW_ROOT}: {e}"))?;
    pivot_root(".", ".").map_err(|e| format!("pivot_root: {e}"))?;
    umount2(".", MntFlags::MNT_DETACH).map_err(|e| format!("detach old root: {e}"))?;
    chdir("/").map_err(|e| format!("chdir /: {e}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn disk_mode_dispatch_rejects_unknown_modes() {
        assert!(is_block("ephemeral-tmpfs"));
        assert!(is_block("btrfs-cow-overlay"));
        assert!(!is_block("virtio-fs-live"));
        assert!(prepare("virtio-fs-live").is_ok());
        assert!(prepare("snapshot-restore").is_ok());
        assert!(prepare("not-a-disk-mode").is_err());
    }
}
