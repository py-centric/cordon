//! Gate 3.5 live supervisor executed inside the Bubblewrap tail of a MicroVM plan.

mod control;
mod vmm;
mod workspace;

use std::io::{IsTerminal, Read as _};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};

use base64::Engine as _;
use nix::fcntl::{Flock, FlockArg};

use crate::domain::{GuestExecEnvelope, MicroVmCompileContext, MicroVmSpec, NetworkMode, TapSlot};
use crate::error::CordonError;

use super::compile_microvm_plan;

#[cfg(test)]
pub(crate) static SOCKET_TEST_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

/// Host tap-lock directory. It must be bind-mounted into the bwrap view for auto tap selection.
pub const TAP_LOCK_DIR: &str = "/run/cordon/tap";
/// Default guest DNS resolver.
pub const DEFAULT_GUEST_DNS: &str = "10.200.1.1";

struct TapLease {
    slot: TapSlot,
    _lock: Flock<std::fs::File>,
}

impl TapLease {
    fn acquire() -> Result<Option<Self>, CordonError> {
        if !Path::new(TAP_LOCK_DIR).is_dir() {
            return Ok(None);
        }
        for index in 0..TapSlot::MAX_POOL {
            let path = format!("{TAP_LOCK_DIR}/{index}.lock");
            let file = std::fs::OpenOptions::new()
                .create(true)
                .write(true)
                .truncate(false)
                .mode(0o600)
                .open(&path)?;
            if let Ok(lock) = Flock::lock(file, FlockArg::LockExclusiveNonblock) {
                return Ok(Some(Self {
                    slot: TapSlot::new(index)?,
                    _lock: lock,
                }));
            }
        }
        Err(CordonError::MicroVmUnavailable(
            "all MicroVM tap slots are busy".to_owned(),
        ))
    }
}

/// Runs the live MicroVM supervisor.
pub fn supervise(
    spec_json: &str,
    run_id: &str,
    tap_mode: &str,
    forward_env: &str,
    argv: &[String],
) -> Result<i32, CordonError> {
    if argv.is_empty() {
        return Err(CordonError::EmptyCommand);
    }
    let spec = serde_json::from_str::<MicroVmSpec>(spec_json)
        .map_err(|e| CordonError::InvalidInput(format!("invalid MicroVM spec: {e}")))?;
    let workspace = std::env::current_dir()?;
    let lease = if tap_mode == "none" {
        None
    } else {
        TapLease::acquire()?
    };
    let tap_slot = lease.as_ref().map(|lease| lease.slot);
    let network_mode = if tap_slot.is_some() {
        NetworkMode::Inspected
    } else {
        NetworkMode::None
    };
    let mut env = std::collections::BTreeMap::new();
    for key in forward_env.split(',').filter(|key| !key.is_empty()) {
        if let Ok(value) = std::env::var(key) {
            env.insert(key.to_owned(), value);
        }
    }
    let ctx = MicroVmCompileContext {
        workspace: crate::domain::CanonicalPath::resolve(&workspace)?,
        command: argv.to_vec(),
        env,
        network_mode,
        dns: std::env::var("CORDON_VM_DNS").unwrap_or_else(|_| DEFAULT_GUEST_DNS.to_owned()),
        tap_slot,
        run_id: run_id.to_owned(),
        tty: std::io::stdout().is_terminal(),
    };
    let mut plan = compile_microvm_plan(&spec, &ctx)?;
    plan.envelope.entropy_b64 = Some(random_entropy()?);

    workspace::prepare(&spec, &workspace, run_id)?;
    let result = run_vm(&plan);
    workspace::cleanup(&spec, run_id);
    drop(lease);
    result
}

fn run_vm(plan: &crate::domain::MicroVmExecutionPlan) -> Result<i32, CordonError> {
    let (virtiofsd, mut vmm) = vmm::start(plan)?;
    let result = drive_guest(plan);
    let _ = vmm.kill();
    let _ = vmm.wait();
    if let Some(mut child) = virtiofsd {
        let _ = child.kill();
        let _ = child.wait();
    }
    result
}

fn drive_guest(plan: &crate::domain::MicroVmExecutionPlan) -> Result<i32, CordonError> {
    let mut control = control::connect(plan.backend)?;
    control::wait_ready(&mut control)?;
    if let Ok(name) = std::env::var("CORDON_VM_SNAPSHOT_CREATE") {
        vmm::create_snapshot(&name)?;
        return Ok(0);
    }
    control::send_envelope(&mut control, &plan.envelope)?;
    control::wait_exit(&mut control)
}

fn random_entropy() -> Result<String, CordonError> {
    let mut bytes = [0_u8; 64];
    std::fs::File::open("/dev/urandom")?.read_exact(&mut bytes)?;
    Ok(base64::engine::general_purpose::STANDARD.encode(bytes))
}

/// Builds the envelope used by tests and plan inspection.
pub fn build_envelope_for_test(
    spec: &MicroVmSpec,
    ctx: &MicroVmCompileContext,
) -> Result<GuestExecEnvelope, CordonError> {
    let plan = compile_microvm_plan(spec, ctx)?;
    Ok(plan.envelope)
}

/// Returns the workspace path used by the supervisor.
pub fn supervisor_workspace() -> Result<PathBuf, CordonError> {
    Ok(std::env::current_dir()?)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn entropy_is_64_decoded_bytes() {
        let encoded = random_entropy().unwrap_or_else(|e| panic!("entropy: {e}"));
        let decoded = base64::engine::general_purpose::STANDARD
            .decode(encoded)
            .unwrap_or_else(|e| panic!("decode: {e}"));
        assert_eq!(decoded.len(), 64);
    }

    #[test]
    fn tap_lease_is_fail_closed_when_pool_is_absent() {
        if !Path::new(TAP_LOCK_DIR).is_dir() {
            assert!(TapLease::acquire().is_ok_and(|lease| lease.is_none()));
        }
    }

    #[test]
    fn supervisor_workspace_is_current_directory() {
        let workspace = supervisor_workspace().unwrap_or_else(|e| panic!("cwd: {e}"));
        assert!(workspace.is_dir());
    }
}

#[cfg(test)]
mod live_tests {
    use std::os::unix::fs::PermissionsExt;

    use super::*;
    use crate::domain::{
        GuestExecEnvelope, IsolationBackend, MicroVmExecutionPlan, RawMicroVmSpec, VmDiskMode,
    };

    #[test]
    fn run_vm_drives_a_fake_vmm_and_guest_control_channel() {
        let _guard = SOCKET_TEST_LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let home = std::env::var("HOME").unwrap_or_else(|_| "/tmp".to_owned());
        let kernel = Path::new(&home).join(".local/share/cordon/kernels/test-vmlinux");
        let rootfs = Path::new(&home).join(".local/share/cordon/images/test-rootfs.ext4");
        std::fs::create_dir_all(kernel.parent().unwrap_or(Path::new("/tmp")))
            .unwrap_or_else(|e| panic!("mkdir: {e}"));
        std::fs::create_dir_all(rootfs.parent().unwrap_or(Path::new("/tmp")))
            .unwrap_or_else(|e| panic!("mkdir: {e}"));
        std::fs::write(&kernel, b"kernel").unwrap_or_else(|e| panic!("kernel: {e}"));
        std::fs::write(&rootfs, b"rootfs").unwrap_or_else(|e| panic!("rootfs: {e}"));
        let spec = MicroVmSpec::try_from(RawMicroVmSpec {
            backend: IsolationBackend::Firecracker,
            vcpus: Some(1),
            memory_mib: Some(128),
            disk_mode: Some(VmDiskMode::EphemeralTmpfs),
            kernel_image: Some(kernel.to_string_lossy().into_owned()),
            rootfs_image: Some(rootfs.to_string_lossy().into_owned()),
            snapshot: None,
            rate_limits: None,
        })
        .unwrap_or_else(|e| panic!("spec: {e}"));

        std::fs::create_dir_all(crate::microvm::VM_RUNTIME_DIR)
            .unwrap_or_else(|e| panic!("runtime: {e}"));
        let script = Path::new(crate::microvm::VM_RUNTIME_DIR).join("fake-vmm.py");
        std::fs::write(
            &script,
            r#"#!/usr/bin/env python3
import json, os, socket, struct, time
api = socket.socket(socket.AF_UNIX); api.bind("/tmp/cordon-vm/fc.sock"); api.listen(1)
ctl = socket.socket(socket.AF_UNIX); ctl.bind("/tmp/cordon-vm/vsock.sock"); ctl.listen(1)
conn, _ = ctl.accept()
line = b""
while not line.endswith(b"\n"):
    line += conn.recv(1)
conn.sendall(b"OK 1024\n")
def send(obj):
    body = json.dumps(obj).encode()
    conn.sendall(struct.pack(">I", len(body)) + body)
send({"v": 1, "event": "ready"})
length = struct.unpack(">I", conn.recv(4))[0]
body = conn.recv(length)
send({"v": 1, "event": "exit", "code": 5})
time.sleep(0.5)
"#,
        )
        .unwrap_or_else(|e| panic!("script: {e}"));
        let mut perms = std::fs::metadata(&script)
            .unwrap_or_else(|e| panic!("meta: {e}"))
            .permissions();
        perms.set_mode(0o755);
        std::fs::set_permissions(&script, perms).unwrap_or_else(|e| panic!("chmod: {e}"));

        let plan = MicroVmExecutionPlan {
            backend: IsolationBackend::Firecracker,
            disk_mode: VmDiskMode::EphemeralTmpfs,
            spec: spec.clone(),
            run_id: "fake-run".to_owned(),
            tap_slot: None,
            virtiofsd_argv: None,
            vmm_argv: vec![script.to_string_lossy().into_owned()],
            firecracker_api: Vec::new(),
            device_binds: vec!["/dev/kvm".to_owned()],
            control_socket: crate::microvm::FC_VSOCK_SOCKET.to_owned(),
            envelope: GuestExecEnvelope {
                v: GuestExecEnvelope::VERSION,
                argv: vec!["true".to_owned()],
                cwd: "/".to_owned(),
                env: std::collections::BTreeMap::new(),
                net: None,
                ca_bundle_from: None,
                tty: false,
                uid: None,
                gid: None,
                entropy_b64: None,
            },
        };
        assert_eq!(run_vm(&plan).unwrap_or_else(|e| panic!("run: {e}")), 5);
        let _ = std::fs::remove_dir_all(crate::microvm::VM_RUNTIME_DIR);
        let _ = std::fs::remove_file(kernel);
        let _ = std::fs::remove_file(rootfs);
    }
}
