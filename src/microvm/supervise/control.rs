//! Host side of the guest control channel (virtio-serial or Firecracker vsock).

use std::io::{Read, Write};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::time::{Duration, Instant};

use serde_json::Value;

use crate::domain::{GuestExecEnvelope, IsolationBackend};
use crate::error::CordonError;

use super::super::{FC_VSOCK_SOCKET, GUEST_CONTROL_VSOCK_PORT, QEMU_CONTROL_SOCKET};

const MAX_FRAME: usize = 1024 * 1024;

/// Connects to the guest control channel, waiting for the VMM socket to appear.
pub fn connect(backend: IsolationBackend) -> Result<UnixStream, CordonError> {
    let socket = match backend {
        IsolationBackend::Firecracker => FC_VSOCK_SOCKET,
        IsolationBackend::QemuMicrovm => QEMU_CONTROL_SOCKET,
        _ => {
            return Err(CordonError::UnsupportedVmOption(
                "control channel requires a MicroVM backend".to_owned(),
            ));
        }
    };
    wait_for_path(Path::new(socket), Duration::from_secs(30))?;
    if backend == IsolationBackend::Firecracker {
        return connect_hybrid_vsock(socket);
    }
    let stream = UnixStream::connect(socket).map_err(|e| {
        CordonError::InvalidInput(format!("connect guest control socket '{socket}': {e}"))
    })?;
    stream
        .set_read_timeout(Some(Duration::from_secs(30)))
        .map_err(|e| CordonError::InvalidInput(format!("control timeout: {e}")))?;
    Ok(stream)
}

/// Retries the Firecracker hybrid-vsock handshake until the guest listens.
///
/// The VMM creates its vsock proxy as soon as the device is configured, but the proxy
/// closes host connections (or reports `KO`) until `cordon-guest-init` is listening on the
/// port. A booting guest takes hundreds of milliseconds to get there, so the handshake has
/// to be retried rather than attempted once.
fn connect_hybrid_vsock(socket: &str) -> Result<UnixStream, CordonError> {
    let deadline = Instant::now() + Duration::from_secs(30);
    let mut last;
    loop {
        match UnixStream::connect(socket) {
            Ok(mut stream) => {
                let attempt = stream
                    .set_read_timeout(Some(Duration::from_secs(2)))
                    .map_err(|e| CordonError::InvalidInput(format!("control timeout: {e}")))
                    .and_then(|()| {
                        stream.write_all(
                            format!("CONNECT {GUEST_CONTROL_VSOCK_PORT}\n").as_bytes(),
                        )?;
                        read_line(&mut stream)
                    });
                match attempt {
                    Ok(line) if line.starts_with("OK ") => {
                        stream
                            .set_read_timeout(Some(Duration::from_secs(30)))
                            .map_err(|e| {
                                CordonError::InvalidInput(format!("control timeout: {e}"))
                            })?;
                        return Ok(stream);
                    }
                    Ok(line) => last = format!("proxy replied '{line}'"),
                    Err(err) => last = err.to_string(),
                }
            }
            Err(err) => last = err.to_string(),
        }
        if Instant::now() >= deadline {
            return Err(CordonError::InvalidInput(format!(
                "guest control channel '{socket}' never became ready: {last}"
            )));
        }
        std::thread::sleep(Duration::from_millis(100));
    }
}

fn read_line(stream: &mut UnixStream) -> Result<String, CordonError> {
    let mut line = Vec::new();
    let mut byte = [0_u8; 1];
    while line.len() < 256 {
        stream
            .read_exact(&mut byte)
            .map_err(|e| CordonError::InvalidInput(format!("control line: {e}")))?;
        if byte[0] == b'\n' {
            break;
        }
        line.push(byte[0]);
    }
    Ok(String::from_utf8_lossy(&line).trim().to_owned())
}

/// Waits until a guest `ready` event arrives.
pub fn wait_ready(stream: &mut UnixStream) -> Result<(), CordonError> {
    let event = read_frame(stream)?;
    if event.get("event").and_then(Value::as_str) == Some("ready") {
        Ok(())
    } else {
        Err(CordonError::InvalidInput(format!(
            "guest did not report ready: {event}"
        )))
    }
}

/// Sends the command envelope to the guest.
pub fn send_envelope(
    stream: &mut UnixStream,
    envelope: &GuestExecEnvelope,
) -> Result<(), CordonError> {
    let body = serde_json::to_vec(envelope)?;
    if body.len() > MAX_FRAME {
        return Err(CordonError::InvalidInput(
            "guest envelope exceeds 1 MiB".to_owned(),
        ));
    }
    let len = u32::try_from(body.len())
        .map_err(|_| CordonError::InvalidInput("envelope too large".to_owned()))?;
    stream.write_all(&len.to_be_bytes())?;
    stream.write_all(&body)?;
    stream.flush()?;
    Ok(())
}

/// Waits for the guest `exit` event and returns the workload status.
pub fn wait_exit(stream: &mut UnixStream) -> Result<i32, CordonError> {
    loop {
        let event = read_frame(stream)?;
        match event.get("event").and_then(Value::as_str) {
            Some("exit") => {
                return Ok(event
                    .get("code")
                    .and_then(Value::as_i64)
                    .and_then(|code| i32::try_from(code).ok())
                    .unwrap_or(1));
            }
            Some("error") => {
                return Err(CordonError::InvalidInput(format!(
                    "guest error: {}",
                    event
                        .get("reason")
                        .and_then(Value::as_str)
                        .unwrap_or("unknown")
                )));
            }
            _ => {}
        }
    }
}

fn read_frame(stream: &mut UnixStream) -> Result<Value, CordonError> {
    let mut len = [0_u8; 4];
    stream.read_exact(&mut len)?;
    let size = u32::from_be_bytes(len) as usize;
    if size == 0 || size > MAX_FRAME {
        return Err(CordonError::InvalidInput(format!(
            "invalid guest frame length {size}"
        )));
    }
    let mut body = vec![0_u8; size];
    stream.read_exact(&mut body)?;
    serde_json::from_slice(&body)
        .map_err(|e| CordonError::InvalidInput(format!("guest frame JSON: {e}")))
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
    use std::os::unix::net::UnixListener;
    use std::sync::Mutex;

    use super::*;

    static SOCKET_LOCK: Mutex<()> = Mutex::new(());

    fn frame(value: &Value) -> Vec<u8> {
        let body = serde_json::to_vec(value).unwrap_or_else(|e| panic!("json: {e}"));
        let mut out = u32::try_from(body.len())
            .unwrap_or(0)
            .to_be_bytes()
            .to_vec();
        out.extend(body);
        out
    }

    #[test]
    fn qemu_control_connect_waits_for_socket_and_connects() {
        let _guard = SOCKET_LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let _global = crate::microvm::supervise::SOCKET_TEST_LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        std::fs::create_dir_all(crate::microvm::VM_RUNTIME_DIR)
            .unwrap_or_else(|e| panic!("mkdir: {e}"));
        let _ = std::fs::remove_file(QEMU_CONTROL_SOCKET);
        let listener =
            UnixListener::bind(QEMU_CONTROL_SOCKET).unwrap_or_else(|e| panic!("bind: {e}"));
        let handle = std::thread::spawn(move || {
            let _ = listener.accept();
        });
        let stream =
            connect(IsolationBackend::QemuMicrovm).unwrap_or_else(|e| panic!("connect: {e}"));
        drop(stream);
        let _ = handle.join();
        let _ = std::fs::remove_file(QEMU_CONTROL_SOCKET);
    }

    #[test]
    fn ready_envelope_and_exit_frames_round_trip() {
        let _guard = SOCKET_LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let _global = crate::microvm::supervise::SOCKET_TEST_LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let dir = std::env::temp_dir().join(format!("cordon-ctl-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap_or_else(|e| panic!("mkdir: {e}"));
        let path = dir.join("ctl.sock");
        let listener = UnixListener::bind(&path).unwrap_or_else(|e| panic!("bind: {e}"));
        let mut client = UnixStream::connect(&path).unwrap_or_else(|e| panic!("connect: {e}"));
        let (mut server, _) = listener.accept().unwrap_or_else(|e| panic!("accept: {e}"));

        server
            .write_all(&frame(&serde_json::json!({"v": 1, "event": "ready"})))
            .unwrap_or_else(|e| panic!("ready: {e}"));
        wait_ready(&mut client).unwrap_or_else(|e| panic!("wait: {e}"));

        let envelope = GuestExecEnvelope {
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
        };
        send_envelope(&mut client, &envelope).unwrap_or_else(|e| panic!("send: {e}"));
        let mut len = [0_u8; 4];
        server
            .read_exact(&mut len)
            .unwrap_or_else(|e| panic!("len: {e}"));
        let mut body = vec![0_u8; u32::from_be_bytes(len) as usize];
        server
            .read_exact(&mut body)
            .unwrap_or_else(|e| panic!("body: {e}"));
        let decoded: GuestExecEnvelope =
            serde_json::from_slice(&body).unwrap_or_else(|e| panic!("decode: {e}"));
        assert_eq!(decoded.argv, vec!["true".to_owned()]);

        server
            .write_all(&frame(
                &serde_json::json!({"v": 1, "event": "exit", "code": 3}),
            ))
            .unwrap_or_else(|e| panic!("exit: {e}"));
        assert_eq!(
            wait_exit(&mut client).unwrap_or_else(|e| panic!("wait: {e}")),
            3
        );
        let _ = std::fs::remove_dir_all(dir);
    }
}
