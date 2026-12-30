//! Cordon guest PID 1: mount guest filesystems, receive an exec envelope over the
//! control channel, run the workload, report its exit status and power off.

#![forbid(unsafe_code)]

#[path = "cordon_guest_init/guest_root.rs"]
mod guest_root;

use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::os::fd::{AsRawFd, OwnedFd};
use std::os::unix::process::CommandExt;
use std::path::Path;
use std::process::Command;

use base64::Engine as _;
use nix::mount::{MsFlags, mount};
use nix::sys::reboot::{RebootMode, reboot};
use nix::sys::socket::{
    AddressFamily, Backlog, SockFlag, SockType, VsockAddr, accept, bind, listen, socket,
};
use serde::Deserialize;

const VERSION: u32 = 1;
const MAX_FRAME: usize = 1024 * 1024;
const VSOCK_PORT: u32 = 1024;

#[derive(Debug, Deserialize)]
struct NetConfig {
    addr: String,
    gw: String,
    dns: String,
}

#[derive(Debug, Deserialize)]
struct Envelope {
    v: u32,
    argv: Vec<String>,
    cwd: String,
    #[serde(default)]
    env: BTreeMap<String, String>,
    #[serde(default)]
    net: Option<NetConfig>,
    #[serde(default)]
    entropy_b64: Option<String>,
    #[serde(default)]
    uid: Option<u32>,
    #[serde(default)]
    gid: Option<u32>,
    #[serde(default)]
    tty: bool,
}

fn main() {
    if let Err(err) = run() {
        eprintln!("cordon-guest-init: {err}");
        let _ = reboot(RebootMode::RB_POWER_OFF);
        std::process::exit(1);
    }
}

fn run() -> Result<(), String> {
    mount_guest_filesystems()?;
    let disk_mode = kernel_arg("cordon.disk_mode").unwrap_or_else(|| "virtio-fs-live".to_owned());
    guest_root::prepare(&disk_mode)?;
    if guest_root::is_block(&disk_mode) {
        // The block-root switch mounts a new root, so /proc, /sys, /run, and /tmp need
        // fresh mounts there. /dev was carried over and is reused.
        mount_guest_filesystems()?;
    }
    let control = kernel_arg("cordon.ctl").unwrap_or_else(|| "virtio-serial".to_owned());
    let mut channel = open_control_channel(&control)?;
    send_event(&mut channel, "ready", None, None)?;
    let envelope = read_envelope(&mut channel)?;
    if envelope.v != VERSION {
        return Err(format!("unsupported envelope version {}", envelope.v));
    }
    if envelope.argv.is_empty() {
        return Err("envelope argv is empty".to_owned());
    }
    if let Some(entropy) = envelope.entropy_b64.as_deref() {
        let bytes = base64::engine::general_purpose::STANDARD
            .decode(entropy)
            .map_err(|e| format!("entropy decode: {e}"))?;
        let mut urandom = OpenOptions::new()
            .write(true)
            .open("/dev/urandom")
            .map_err(|e| format!("open /dev/urandom: {e}"))?;
        urandom
            .write_all(&bytes)
            .map_err(|e| format!("seed entropy: {e}"))?;
    }
    if guest_root::is_block(&disk_mode) {
        guest_root::mount_workspace(&envelope.cwd)?;
    }
    configure_network(envelope.net.as_ref())?;
    let code = run_workload(&envelope)?;
    send_event(&mut channel, "exit", Some(code), None)?;
    // Give the vsock transport a moment to deliver the final frame before powering off;
    // Firecracker otherwise may drop the last buffer when the guest resets.
    std::thread::sleep(std::time::Duration::from_millis(250));
    let _ = reboot(RebootMode::RB_POWER_OFF);
    Ok(())
}

fn mount_guest_filesystems() -> Result<(), String> {
    use nix::sys::statfs::{PROC_SUPER_MAGIC, SYSFS_MAGIC, TMPFS_MAGIC, statfs};

    for dir in ["/proc", "/sys", "/dev", "/run", "/tmp", "/etc"] {
        fs::create_dir_all(dir).map_err(|e| format!("mkdir {dir}: {e}"))?;
    }
    let mounted_as =
        |path: &str, magic| statfs(path).is_ok_and(|stats| stats.filesystem_type() == magic);
    let flags = MsFlags::MS_NOSUID | MsFlags::MS_NOEXEC | MsFlags::MS_NODEV;
    if !mounted_as("/proc", PROC_SUPER_MAGIC) {
        mount(Some("proc"), "/proc", Some("proc"), flags, None::<&str>)
            .map_err(|e| format!("mount /proc: {e}"))?;
    }
    if !mounted_as("/sys", SYSFS_MAGIC) {
        mount(Some("sysfs"), "/sys", Some("sysfs"), flags, None::<&str>)
            .map_err(|e| format!("mount /sys: {e}"))?;
    }
    // Kernels built with CONFIG_DEVTMPFS_MOUNT already mount devtmpfs before init runs,
    // and only one devtmpfs instance may exist. Reuse it, but never inherit MS_NODEV:
    // the guest must be able to open /dev/vda, /dev/vdb, and /dev/vsock.
    if !mounted_as("/dev", TMPFS_MAGIC) {
        mount(
            Some("devtmpfs"),
            "/dev",
            Some("devtmpfs"),
            MsFlags::MS_NOSUID,
            None::<&str>,
        )
        .map_err(|e| format!("mount /dev: {e}"))?;
    }
    if !mounted_as("/run", TMPFS_MAGIC) {
        mount(
            Some("tmpfs"),
            "/run",
            Some("tmpfs"),
            flags,
            Some("mode=0755"),
        )
        .map_err(|e| format!("mount /run: {e}"))?;
    }
    if !mounted_as("/tmp", TMPFS_MAGIC) {
        mount(
            Some("tmpfs"),
            "/tmp",
            Some("tmpfs"),
            flags,
            Some("mode=1777"),
        )
        .map_err(|e| format!("mount /tmp: {e}"))?;
    }
    Ok(())
}

fn kernel_arg(name: &str) -> Option<String> {
    let cmdline = fs::read_to_string("/proc/cmdline").ok()?;
    cmdline
        .split_whitespace()
        .find_map(|arg| arg.strip_prefix(&format!("{name}=")).map(ToOwned::to_owned))
}

fn open_control_channel(kind: &str) -> Result<File, String> {
    if kind == "vsock" {
        // Firecracker's hybrid vsock is host-initiated: the host connects to the Unix
        // socket and issues `CONNECT <port>`, which pairs with the guest listener.
        let fd: OwnedFd = socket(
            AddressFamily::Vsock,
            SockType::Stream,
            SockFlag::empty(),
            None,
        )
        .map_err(|e| format!("vsock socket: {e}"))?;
        let addr = VsockAddr::new(u32::MAX, VSOCK_PORT);
        bind(fd.as_raw_fd(), &addr).map_err(|e| format!("vsock bind: {e}"))?;
        let backlog = Backlog::new(1).map_err(|e| format!("vsock backlog: {e}"))?;
        listen(&fd, backlog).map_err(|e| format!("vsock listen: {e}"))?;
        let accepted = accept(&fd).map_err(|e| format!("vsock accept: {e}"))?;
        return Ok(File::from(accepted));
    }
    for path in ["/dev/virtio-ports/org.cordon.ctl", "/dev/vport0p1"] {
        if Path::new(path).exists() {
            return OpenOptions::new()
                .read(true)
                .write(true)
                .open(path)
                .map_err(|e| format!("open {path}: {e}"));
        }
    }
    Err("virtio-serial control device not found".to_owned())
}

fn read_envelope(channel: &mut File) -> Result<Envelope, String> {
    let mut len = [0_u8; 4];
    channel
        .read_exact(&mut len)
        .map_err(|e| format!("read frame length: {e}"))?;
    let size = u32::from_be_bytes(len) as usize;
    if size == 0 || size > MAX_FRAME {
        return Err(format!("invalid frame length {size}"));
    }
    let mut body = vec![0_u8; size];
    channel
        .read_exact(&mut body)
        .map_err(|e| format!("read frame body: {e}"))?;
    serde_json::from_slice(&body).map_err(|e| format!("parse envelope: {e}"))
}

fn send_event(
    channel: &mut File,
    event: &str,
    code: Option<i32>,
    reason: Option<&str>,
) -> Result<(), String> {
    let payload = serde_json::json!({
        "v": VERSION,
        "event": event,
        "code": code,
        "reason": reason,
    });
    let body = serde_json::to_vec(&payload).map_err(|e| format!("serialize event: {e}"))?;
    let len = u32::try_from(body.len()).map_err(|_| "event too large".to_owned())?;
    channel
        .write_all(&len.to_be_bytes())
        .and_then(|()| channel.write_all(&body))
        .and_then(|()| channel.flush())
        .map_err(|e| format!("write event: {e}"))
}

fn configure_network(net: Option<&NetConfig>) -> Result<(), String> {
    let Some(net) = net else {
        return Ok(());
    };
    run_command("ip", &["link", "set", "lo", "up"])?;
    run_command("ip", &["addr", "add", &net.addr, "dev", "eth0"])?;
    run_command("ip", &["link", "set", "eth0", "up"])?;
    run_command("ip", &["route", "add", "default", "via", &net.gw])?;
    fs::write(
        "/etc/resolv.conf",
        format!("nameserver {}\noptions edns0 trust-ad\n", net.dns),
    )
    .map_err(|e| format!("write resolv.conf: {e}"))?;
    Ok(())
}

fn run_command(program: &str, args: &[&str]) -> Result<(), String> {
    let status = Command::new(program)
        .args(args)
        .status()
        .map_err(|e| format!("spawn {program}: {e}"))?;
    if status.success() {
        Ok(())
    } else {
        Err(format!("{program} exited with {status}"))
    }
}

fn run_workload(envelope: &Envelope) -> Result<i32, String> {
    let mut command = Command::new(&envelope.argv[0]);
    command
        .args(&envelope.argv[1..])
        .current_dir(&envelope.cwd)
        .env_clear()
        .envs(&envelope.env)
        .stdin(std::process::Stdio::inherit())
        .stdout(std::process::Stdio::inherit())
        .stderr(std::process::Stdio::inherit());
    if let Some(uid) = envelope.uid {
        command.uid(uid);
    }
    if let Some(gid) = envelope.gid {
        command.gid(gid);
    }
    if envelope.tty {
        // The VMM serial console already provides the terminal.
    }
    let status = command
        .status()
        .map_err(|e| format!("exec workload '{}': {e}", envelope.argv[0]))?;
    Ok(status.code().unwrap_or(1))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_path() -> std::path::PathBuf {
        std::env::temp_dir().join(format!("cordon-guest-{}.bin", uuid::Uuid::new_v4()))
    }

    #[test]
    fn envelope_frames_round_trip_and_reject_invalid_lengths() {
        let path = temp_path();
        let envelope = serde_json::json!({
            "v": 1,
            "argv": ["/bin/true"],
            "cwd": "/",
            "env": {"A": "B"},
            "net": null,
            "entropy_b64": null,
            "uid": null,
            "gid": null,
            "tty": false
        });
        let body = serde_json::to_vec(&envelope).unwrap_or_else(|e| panic!("json: {e}"));
        let mut file = File::create(&path).unwrap_or_else(|e| panic!("create: {e}"));
        file.write_all(&u32::try_from(body.len()).unwrap_or(0).to_be_bytes())
            .unwrap_or_else(|e| panic!("len: {e}"));
        file.write_all(&body)
            .unwrap_or_else(|e| panic!("body: {e}"));
        drop(file);
        let mut file = File::open(&path).unwrap_or_else(|e| panic!("open: {e}"));
        let parsed = read_envelope(&mut file).unwrap_or_else(|e| panic!("read: {e}"));
        assert_eq!(parsed.v, 1);
        assert_eq!(parsed.argv, vec!["/bin/true".to_owned()]);

        let mut bad = File::create(&path).unwrap_or_else(|e| panic!("create: {e}"));
        bad.write_all(&0_u32.to_be_bytes())
            .unwrap_or_else(|e| panic!("len: {e}"));
        drop(bad);
        let mut bad = File::open(&path).unwrap_or_else(|e| panic!("open: {e}"));
        assert!(read_envelope(&mut bad).is_err());
        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn mount_and_run_fail_closed_without_privileges_or_control_device() {
        let _ = mount_guest_filesystems();
        assert!(run().is_err());
    }

    #[test]
    fn workload_execution_and_kernel_args_cover_safe_paths() {
        let envelope = Envelope {
            v: 1,
            argv: vec!["/bin/true".to_owned()],
            cwd: "/".to_owned(),
            env: BTreeMap::new(),
            net: None,
            entropy_b64: None,
            uid: None,
            gid: None,
            tty: false,
        };
        assert_eq!(run_workload(&envelope).unwrap_or(99), 0);
        let bad = Envelope {
            argv: vec!["/definitely/missing".to_owned()],
            ..envelope
        };
        assert!(run_workload(&bad).is_err());
        let _ = kernel_arg("cordon.ctl");
        let net = NetConfig {
            addr: "10.0.0.2/30".to_owned(),
            gw: "10.0.0.1".to_owned(),
            dns: "10.0.0.1".to_owned(),
        };
        assert!(configure_network(Some(&net)).is_err());
    }

    #[test]
    fn no_network_and_control_channel_errors_are_safe() {
        assert!(configure_network(None).is_ok());
        assert!(open_control_channel("virtio-serial").is_err());
        assert!(run_command("true", &[]).is_ok());
        assert!(run_command("false", &[]).is_err());
    }

    #[test]
    fn event_frames_carry_exit_status() {
        let path = temp_path();
        let mut file = File::create(&path).unwrap_or_else(|e| panic!("create: {e}"));
        send_event(&mut file, "exit", Some(7), None).unwrap_or_else(|e| panic!("send: {e}"));
        drop(file);
        let mut file = File::open(&path).unwrap_or_else(|e| panic!("open: {e}"));
        let mut len = [0_u8; 4];
        file.read_exact(&mut len)
            .unwrap_or_else(|e| panic!("len: {e}"));
        let mut body = vec![0_u8; u32::from_be_bytes(len) as usize];
        file.read_exact(&mut body)
            .unwrap_or_else(|e| panic!("body: {e}"));
        let value: serde_json::Value =
            serde_json::from_slice(&body).unwrap_or_else(|e| panic!("json: {e}"));
        assert_eq!(value["event"], "exit");
        assert_eq!(value["code"], 7);
        let _ = std::fs::remove_file(path);
    }
}
