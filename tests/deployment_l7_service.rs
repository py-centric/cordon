//! Regressions for first-start log creation and synchronous L7 readiness.

use std::os::unix::fs::PermissionsExt;
use std::process::Command;

const UNIT: &str = include_str!("../packaging/systemd/cordon-l7.service");
const NETNS_UNIT: &str = include_str!("../packaging/systemd/cordon-netns.service");

#[test]
fn host_provisioner_publishes_persistent_namespace_mounts() {
    for directive in [
        "PrivateTmp=false",
        "PrivateMounts=false",
        "ExecStartPost=/usr/sbin/ip netns exec agent-net /bin/true",
        "ExecStartPost=/usr/sbin/ip -4 address show dev veth-host",
        "NoNewPrivileges=true",
        "CapabilityBoundingSet=CAP_NET_ADMIN CAP_NET_RAW CAP_SYS_ADMIN",
    ] {
        assert!(
            NETNS_UNIT.lines().any(|line| line == directive),
            "{directive}"
        );
    }
    assert!(!NETNS_UNIT.lines().any(|line| line == "PrivateTmp=true"));
}

fn service_script() -> anyhow::Result<&'static str> {
    UNIT.lines()
        .find_map(|line| {
            line.strip_prefix("ExecStart=/bin/sh -c '")
                .and_then(|script| script.strip_suffix('\''))
        })
        .ok_or_else(|| anyhow::anyhow!("expected a deferred audit-file redirect"))
}

#[test]
fn l7_unit_defers_audit_open_until_after_directory_setup() -> anyhow::Result<()> {
    assert!(UNIT.lines().any(|line| line == "StandardOutput=journal"));
    assert!(
        !UNIT
            .lines()
            .any(|line| line.starts_with("StandardOutput=append:"))
    );
    for directive in [
        "User=cordon",
        "Group=cordon",
        "LogsDirectory=cordon",
        "LogsDirectoryMode=0750",
        "UMask=0027",
        "NoNewPrivileges=true",
        "ProtectSystem=strict",
        "CapabilityBoundingSet=",
    ] {
        assert!(UNIT.lines().any(|line| line == directive), "{directive}");
    }
    let script = service_script()?;
    assert!(script.starts_with("exec /usr/bin/cordon l7-proxy "));
    assert!(script.ends_with(">> /var/log/cordon/audit.jsonl"));
    Ok(())
}

#[test]
fn deferred_redirect_appends_private_jsonl_and_preserves_exit_status() -> anyhow::Result<()> {
    let root = std::env::temp_dir().join(format!("cordon-l7-unit-{}", uuid::Uuid::new_v4()));
    let logs = root.join("logs");
    std::fs::create_dir_all(&logs)?;
    let mock = root.join("cordon");
    std::fs::write(
        &mock,
        "#!/bin/sh\nprintf '%s\\n' '{\"event\":\"test\"}'\nprintf '%s\\n' 'diagnostic' >&2\nexit 7\n",
    )?;
    std::fs::set_permissions(&mock, std::fs::Permissions::from_mode(0o755))?;
    let script = service_script()?
        .replace("/usr/bin/cordon", &mock.to_string_lossy())
        .replace("/var/log/cordon", &logs.to_string_lossy());
    for _ in 0..2 {
        let output = Command::new("/bin/sh")
            .args(["-c", &format!("umask 0027\n{script}")])
            .output()?;
        assert_eq!(output.status.code(), Some(7));
        assert_eq!(output.stdout, b"");
        assert_eq!(output.stderr, b"diagnostic\n");
    }
    let audit = logs.join("audit.jsonl");
    assert_eq!(
        std::fs::read_to_string(&audit)?,
        "{\"event\":\"test\"}\n{\"event\":\"test\"}\n"
    );
    assert_eq!(
        std::fs::metadata(&audit)?.permissions().mode() & 0o777,
        0o640
    );
    std::fs::remove_dir_all(root)?;
    Ok(())
}

#[test]
fn listener_readiness_is_bounded_and_does_not_send_payloads() {
    let post = UNIT
        .lines()
        .find(|line| line.starts_with("ExecStartPost="))
        .unwrap_or_else(|| panic!("service must wait for its listener"));
    assert!(post.starts_with("ExecStartPost=/usr/bin/timeout 15s "));
    assert!(post.contains(": > /dev/tcp/10.200.1.1/8080"));
    assert!(UNIT.lines().any(|line| line == "TimeoutStartSec=20s"));
}
