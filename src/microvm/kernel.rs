//! Guest kernel command line for MicroVM boot.

use super::{GUEST_INIT_PATH, VIRTIOFS_ROOT_TAG, VM_RUNTIME_DIR};
use crate::domain::{MicroVmSpec, VmDiskMode};

/// Guest init path for the live virtio-fs root.
///
/// The live root is the sandbox view exported by virtiofsd, whose `/tmp` is a writable tmpfs
/// created by Bubblewrap. Block-device roots instead carry the binary at [`GUEST_INIT_PATH`]
/// inside the rootfs image.
pub(super) fn live_guest_init_path() -> String {
    format!("{VM_RUNTIME_DIR}/cordon-guest-init")
}

pub(super) fn kernel_cmdline(spec: &MicroVmSpec, console: &str, control: &str) -> String {
    let root = match spec.disk_mode() {
        VmDiskMode::VirtioFsLive => format!("rootfstype=virtiofs root={VIRTIOFS_ROOT_TAG} rw"),
        VmDiskMode::BtrfsCowOverlay => "root=/dev/vda rw".to_owned(),
        VmDiskMode::EphemeralTmpfs | VmDiskMode::SnapshotRestore => "root=/dev/vda ro".to_owned(),
    };
    let init = if spec.disk_mode() == VmDiskMode::VirtioFsLive {
        live_guest_init_path()
    } else {
        GUEST_INIT_PATH.to_owned()
    };
    let quiet = if std::env::var_os("CORDON_VM_VERBOSE").is_some() {
        ""
    } else {
        " quiet loglevel=0"
    };
    format!(
        "console={console}{quiet} reboot=k panic=-1 {root} init={init} cordon.disk_mode={} cordon.ctl={control}",
        spec.disk_mode().as_str()
    )
}
