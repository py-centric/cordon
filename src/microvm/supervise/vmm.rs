//! VMM lifecycle: virtiofsd, QEMU, and Firecracker API orchestration.

use std::io::{Read, Write};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use crate::domain::{FirecrackerApiCall, IsolationBackend, MicroVmExecutionPlan, SnapshotName};
use crate::error::CordonError;

use super::super::{FC_API_SOCKET, VIRTIOFSD_SOCKET, VM_RUNTIME_DIR};

/// Starts virtiofsd (when required) and the VMM, then applies the Firecracker API sequence.
pub fn start(plan: &MicroVmExecutionPlan) -> Result<(Option<Child>, Child), CordonError> {
    let virtiofsd = if let Some(argv) = &plan.virtiofsd_argv {
        let program = resolve_vmm_binary(&argv[0]);
        let mut command = Command::new(program);
        command
            .args(&argv[1..])
            .stdin(Stdio::null())
            .stdout(Stdio::inherit())
            .stderr(Stdio::inherit());
        let child = command
            .spawn()
            .map_err(|e| CordonError::InvalidInput(format!("start virtiofsd: {e}")))?;
        wait_for_path(Path::new(VIRTIOFSD_SOCKET), Duration::from_secs(20))?;
        Some(child)
    } else {
        None
    };

    let vmm_program = resolve_vmm_binary(&plan.vmm_argv[0]);
    let mut command = Command::new(vmm_program);
    command
        .args(&plan.vmm_argv[1..])
        .stdin(Stdio::inherit())
        .stdout(Stdio::inherit())
        .stderr(Stdio::inherit());
    let vmm = command
        .spawn()
        .map_err(|e| CordonError::InvalidInput(format!("start {}: {e}", plan.vmm_argv[0])))?;

    if plan.backend == IsolationBackend::Firecracker {
        wait_for_path(Path::new(FC_API_SOCKET), Duration::from_secs(20))?;
        for call in &plan.firecracker_api {
            firecracker_put(call)?;
        }
    }
    Ok((virtiofsd, vmm))
}

fn resolve_vmm_binary(name: &str) -> String {
    if let Some(found) = crate::sandbox::find_binary_on_path(name) {
        return found;
    }
    let base = Path::new(name)
        .file_name()
        .and_then(|base| base.to_str())
        .unwrap_or(name);
    let bound = format!("{VM_RUNTIME_DIR}/bin/{base}");
    if Path::new(&bound).is_file() {
        bound
    } else {
        name.to_owned()
    }
}

/// API calls that pause the guest before writing a full named snapshot.
///
/// Firecracker rejects `/snapshot/create` unless the microVM is paused first, so the
/// pause and create calls are built together and kept in order.
pub fn snapshot_api_calls(name: &str) -> Result<Vec<FirecrackerApiCall>, CordonError> {
    let snapshot = SnapshotName::new(name)?;
    let directory = snapshot.directory();
    Ok(vec![
        FirecrackerApiCall {
            method: "PATCH".to_owned(),
            path: "/vm".to_owned(),
            body: serde_json::json!({ "state": "Paused" }),
        },
        FirecrackerApiCall {
            method: "PUT".to_owned(),
            path: "/snapshot/create".to_owned(),
            body: serde_json::json!({
                "snapshot_type": "Full",
                "snapshot_path": format!("{directory}/vm.snap"),
                "mem_file_path": format!("{directory}/vm.mem"),
            }),
        },
    ])
}

/// Pauses the running Firecracker guest and writes a full named snapshot.
pub fn create_snapshot(name: &str) -> Result<(), CordonError> {
    let snapshot = SnapshotName::new(name)?;
    std::fs::create_dir_all(snapshot.directory())?;
    for call in snapshot_api_calls(name)? {
        firecracker_put(&call)?;
    }
    Ok(())
}

fn firecracker_put(call: &FirecrackerApiCall) -> Result<(), CordonError> {
    let body = serde_json::to_string(&call.body)?;
    let mut stream = UnixStream::connect(FC_API_SOCKET).map_err(|e| {
        CordonError::InvalidInput(format!("connect Firecracker API {FC_API_SOCKET}: {e}"))
    })?;
    stream
        .set_read_timeout(Some(Duration::from_secs(15)))
        .map_err(|e| CordonError::InvalidInput(format!("Firecracker timeout: {e}")))?;
    let request = format!(
        "{} {} HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        call.method,
        call.path,
        body.len(),
        body
    );
    stream.write_all(request.as_bytes())?;
    let response = read_http_response(&mut stream)?;
    let status = response.lines().next().unwrap_or_default();
    if status.contains(" 200 ") || status.contains(" 204 ") {
        Ok(())
    } else {
        Err(CordonError::InvalidInput(format!(
            "Firecracker {} {} failed: {status} {}",
            call.method,
            call.path,
            response
                .lines()
                .skip(1)
                .take(4)
                .collect::<Vec<_>>()
                .join(" ")
        )))
    }
}

/// Reads an HTTP/1.1 response without waiting for the server to close the connection.
///
/// Firecracker keeps its API connections alive regardless of the request's `Connection`
/// header, so reading to EOF would block until the socket timeout. Read the headers, then
/// consume exactly `Content-Length` bytes when one is present.
fn read_http_response(stream: &mut UnixStream) -> Result<String, CordonError> {
    let mut response = Vec::new();
    let mut chunk = [0u8; 1024];
    let header_end = loop {
        if let Some(pos) = find_subslice(&response, b"\r\n\r\n") {
            break pos + 4;
        }
        let read = stream.read(&mut chunk)?;
        if read == 0 {
            return Err(CordonError::InvalidInput(
                "Firecracker API closed without a response".to_owned(),
            ));
        }
        response.extend_from_slice(&chunk[..read]);
        if response.len() > 64 * 1024 {
            return Err(CordonError::InvalidInput(
                "Firecracker API response headers too large".to_owned(),
            ));
        }
    };
    let content_length = std::str::from_utf8(&response[..header_end])
        .ok()
        .and_then(|headers| {
            headers.lines().find_map(|line| {
                let (name, value) = line.split_once(':')?;
                name.eq_ignore_ascii_case("content-length")
                    .then(|| value.trim().parse::<usize>().ok())
                    .flatten()
            })
        })
        .unwrap_or(0);
    let mut remaining = content_length.saturating_sub(response.len() - header_end);
    while remaining > 0 {
        let read = stream.read(&mut chunk)?;
        if read == 0 {
            break;
        }
        let take = read.min(remaining);
        response.extend_from_slice(&chunk[..take]);
        remaining -= take;
    }
    Ok(String::from_utf8_lossy(&response).into_owned())
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
}

fn wait_for_path(path: &Path, timeout: Duration) -> Result<(), CordonError> {
    let start = Instant::now();
    while start.elapsed() < timeout {
        if path.exists() {
            return Ok(());
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    Err(CordonError::InvalidInput(format!(
        "timed out waiting for '{}'",
        path.display()
    )))
}

#[cfg(test)]
mod tests {
    use std::io::{Read, Write};
    use std::os::unix::fs::PermissionsExt;
    use std::os::unix::net::UnixListener;
    use std::sync::Mutex;

    use super::*;

    static VMM_LOCK: Mutex<()> = Mutex::new(());

    #[test]
    fn start_launches_virtiofsd_and_vmm_and_returns_children() {
        let _guard = VMM_LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let _global = crate::microvm::supervise::SOCKET_TEST_LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        std::fs::create_dir_all(crate::microvm::VM_RUNTIME_DIR)
            .unwrap_or_else(|e| panic!("mkdir: {e}"));
        let _ = std::fs::remove_file(VIRTIOFSD_SOCKET);
        let _ = std::fs::remove_file(FC_API_SOCKET);
        let fake = Path::new(crate::microvm::VM_RUNTIME_DIR).join("fake.py");
        std::fs::write(
            &fake,
            "#!/usr/bin/env python3\nimport socket,time\nfor p in ['/tmp/cordon-vm/fs.sock','/tmp/cordon-vm/fc.sock']:\n    try:\n        s=socket.socket(socket.AF_UNIX); s.bind(p); s.listen(1)\n    except OSError:\n        pass\ntime.sleep(2)\n",
        )
        .unwrap_or_else(|e| panic!("write: {e}"));
        let mut perms = std::fs::metadata(&fake)
            .unwrap_or_else(|e| panic!("meta: {e}"))
            .permissions();
        perms.set_mode(0o755);
        std::fs::set_permissions(&fake, perms).unwrap_or_else(|e| panic!("chmod: {e}"));
        let home = std::env::var("HOME").unwrap_or_else(|_| "/tmp".to_owned());
        let kernel = Path::new(&home).join(".local/share/cordon/kernels/test-vmm-kernel");
        let rootfs = Path::new(&home).join(".local/share/cordon/images/test-vmm-rootfs.ext4");
        std::fs::create_dir_all(kernel.parent().unwrap_or(Path::new("/tmp")))
            .unwrap_or_else(|e| panic!("mkdir: {e}"));
        std::fs::create_dir_all(rootfs.parent().unwrap_or(Path::new("/tmp")))
            .unwrap_or_else(|e| panic!("mkdir: {e}"));
        std::fs::write(&kernel, b"k").unwrap_or_else(|e| panic!("kernel: {e}"));
        std::fs::write(&rootfs, b"r").unwrap_or_else(|e| panic!("rootfs: {e}"));
        let plan = crate::domain::MicroVmExecutionPlan {
            backend: IsolationBackend::Firecracker,
            disk_mode: crate::domain::VmDiskMode::EphemeralTmpfs,
            spec: crate::domain::MicroVmSpec::try_from(crate::domain::RawMicroVmSpec {
                backend: IsolationBackend::Firecracker,
                disk_mode: Some(crate::domain::VmDiskMode::EphemeralTmpfs),
                kernel_image: Some(kernel.to_string_lossy().into_owned()),
                rootfs_image: Some(rootfs.to_string_lossy().into_owned()),
                ..crate::domain::RawMicroVmSpec::default()
            })
            .unwrap_or_else(|e| panic!("spec: {e}")),
            run_id: "start-test".to_owned(),
            tap_slot: None,
            virtiofsd_argv: Some(vec![fake.to_string_lossy().into_owned()]),
            vmm_argv: vec![fake.to_string_lossy().into_owned()],
            firecracker_api: Vec::new(),
            device_binds: Vec::new(),
            control_socket: crate::microvm::FC_VSOCK_SOCKET.to_owned(),
            envelope: crate::domain::GuestExecEnvelope {
                v: 1,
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
        let (mut virtiofsd, mut vmm) = start(&plan).unwrap_or_else(|e| panic!("start: {e}"));
        let _ = vmm.kill();
        let _ = vmm.wait();
        if let Some(child) = virtiofsd.as_mut() {
            let _ = child.kill();
            let _ = child.wait();
        }
        let _ = std::fs::remove_dir_all(crate::microvm::VM_RUNTIME_DIR);
        let _ = std::fs::remove_file(kernel);
        let _ = std::fs::remove_file(rootfs);
    }

    #[test]
    fn firecracker_api_accepts_success_and_reports_failure() {
        let _guard = VMM_LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let _global = crate::microvm::supervise::SOCKET_TEST_LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        std::fs::create_dir_all(crate::microvm::VM_RUNTIME_DIR)
            .unwrap_or_else(|e| panic!("mkdir: {e}"));
        let _ = std::fs::remove_file(FC_API_SOCKET);
        let listener = UnixListener::bind(FC_API_SOCKET).unwrap_or_else(|e| panic!("bind: {e}"));
        let handle = std::thread::spawn(move || {
            for response in [
                "HTTP/1.1 204 No Content\r\n\r\n",
                "HTTP/1.1 400 Bad Request\r\n\r\n",
            ] {
                let Ok((mut stream, _)) = listener.accept() else {
                    break;
                };
                let mut raw = Vec::new();
                let mut buf = [0_u8; 1024];
                while let Ok(n) = stream.read(&mut buf) {
                    if n == 0 {
                        break;
                    }
                    raw.extend_from_slice(&buf[..n]);
                    if raw.windows(4).any(|w| w == b"\r\n\r\n") {
                        break;
                    }
                }
                let _ = stream.write_all(response.as_bytes());
            }
        });
        let call = FirecrackerApiCall {
            method: "PUT".to_owned(),
            path: "/machine-config".to_owned(),
            body: serde_json::json!({"vcpu_count": 1}),
        };
        assert!(firecracker_put(&call).is_ok());
        assert!(firecracker_put(&call).is_err());
        let _ = handle.join();
        let _ = std::fs::remove_file(FC_API_SOCKET);
    }

    #[test]
    fn snapshot_calls_pause_the_vm_before_creating_the_snapshot() {
        let calls = snapshot_api_calls("warm-01").unwrap_or_else(|e| panic!("calls: {e}"));
        assert_eq!(calls.len(), 2);
        assert_eq!(calls[0].method, "PATCH");
        assert_eq!(calls[0].path, "/vm");
        assert_eq!(calls[0].body["state"], "Paused");
        assert_eq!(calls[1].method, "PUT");
        assert_eq!(calls[1].path, "/snapshot/create");
        assert_eq!(
            calls[1].body["snapshot_path"],
            "/var/lib/cordon/snapshots/warm-01/vm.snap"
        );
        assert_eq!(
            calls[1].body["mem_file_path"],
            "/var/lib/cordon/snapshots/warm-01/vm.mem"
        );
    }
}
