use super::*;
use crate::model::MicroVmSpec;
use crate::model::SandboxStatus;

fn record() -> SandboxRecord {
    SandboxRecord {
        id: "id-1".to_owned(),
        name: "demo".to_owned(),
        profile: "ai-agent".to_owned(),
        workspace: ".".to_owned(),
        config_content: None,
        config_format: None,
        command: vec!["/bin/echo".to_owned(), "hello world".to_owned()],
        memory_limit_mb: None,
        cpu_quota_percent: None,
        pids_max: None,
        microvm: Some(MicroVmSpec {
            backend: "firecracker".to_owned(),
            vcpus: Some(1),
            memory_mib: Some(256),
            disk_mode: Some("ephemeral-tmpfs".to_owned()),
            kernel_image: Some("/boot/vmlinux".to_owned()),
            rootfs_image: Some("/var/lib/cordon/images/root.ext4".to_owned()),
            snapshot: None,
            rate_limits: Some(crate::model::RateLimits {
                disk_iops: Some(5000),
                disk_bandwidth_mib_s: None,
                net_bandwidth_mbit_s: None,
            }),
        }),
        status: SandboxStatus::Configured,
        last_error: None,
        created_at: "now".to_owned(),
        updated_at: "now".to_owned(),
    }
}

#[test]
fn from_record_preserves_none_and_full_microvm_fields() {
    let form = SandboxForm::from_record(&record());
    assert_eq!(form.memory_limit_mb, "");
    assert_eq!(form.cpu_quota_percent, "");
    assert_eq!(form.pids_max, "");
    assert_eq!(form.command, "/bin/echo \"hello world\"");
    assert!(form.microvm_enabled);
    assert_eq!(form.microvm.backend, "firecracker");
    assert_eq!(form.microvm.kernel_image, "/boot/vmlinux");
    assert_eq!(form.microvm.disk_iops, "5000");
    let payload = form
        .create_payload()
        .unwrap_or_else(|e| panic!("payload: {e}"));
    assert_eq!(payload["memory_limit_mb"], serde_json::Value::Null);
    assert_eq!(payload["microvm"]["backend"], "firecracker");
    assert_eq!(payload["microvm"]["kernel_image"], "/boot/vmlinux");
    assert_eq!(payload["microvm"]["rate_limits"]["disk_iops"], 5000);
}

#[test]
fn update_payload_sets_clear_flags_and_removes_microvm() {
    let mut form = SandboxForm::from_record(&record());
    form.memory_limit_mb.clear();
    form.config_content.clear();
    form.microvm_enabled = false;
    let payload = form
        .update_payload()
        .unwrap_or_else(|e| panic!("payload: {e}"));
    assert_eq!(payload["clear_memory_limit_mb"], true);
    assert_eq!(payload["clear_cpu_quota_percent"], true);
    assert_eq!(payload["clear_pids_max"], true);
    assert_eq!(payload["clear_config"], true);
    assert_eq!(payload["clear_microvm"], true);
    assert!(payload.get("microvm").is_none());
}

#[test]
fn validation_rejects_backend_disk_and_image_mismatches() {
    let mut form = SandboxForm {
        microvm_enabled: true,
        ..SandboxForm::default()
    };
    form.microvm.backend = "qemu".to_owned();
    assert!(form.validate().is_err());
    form.microvm.backend = "firecracker".to_owned();
    form.microvm.disk_mode = "virtio-fs-live".to_owned();
    assert!(form.validate().is_err());
    form.microvm.disk_mode = "ephemeral-tmpfs".to_owned();
    form.microvm.kernel_image.clear();
    assert!(form.validate().is_err());
    form.microvm.kernel_image = "/boot/vmlinux".to_owned();
    form.microvm.rootfs_image.clear();
    assert!(form.validate().is_err());
    form.microvm.rootfs_image = "/var/lib/cordon/images/root.ext4".to_owned();
    form.microvm.disk_mode = "snapshot-restore".to_owned();
    assert!(form.validate().is_err());
    form.microvm.snapshot = "warm-01".to_owned();
    form.microvm.backend = "qemu-microvm".to_owned();
    assert!(form.validate().is_err());
}

#[test]
fn command_parsing_preserves_quotes_and_reports_malformed_input() {
    assert_eq!(
        parse_command_line("/bin/echo 'hello world' \"a\\\"b\"").unwrap_or_default(),
        vec![
            "/bin/echo".to_owned(),
            "hello world".to_owned(),
            "a\"b".to_owned()
        ]
    );
    let joined = join_command(&["/bin/echo".to_owned(), "hello world".to_owned()]);
    assert_eq!(joined, "/bin/echo \"hello world\"");
    assert_eq!(
        parse_command_line(&joined).unwrap_or_default(),
        vec!["/bin/echo".to_owned(), "hello world".to_owned()]
    );
    assert!(parse_command_line("echo 'unterminated").is_err());
    assert!(parse_command_line("echo trailing\\").is_err());
}

#[test]
fn numeric_bounds_are_enforced() {
    let mut form = SandboxForm {
        memory_limit_mb: "not-a-number".to_owned(),
        ..SandboxForm::default()
    };
    assert!(form.create_payload().is_err());
    form.memory_limit_mb = "2048".to_owned();
    form.microvm_enabled = true;
    form.microvm.kernel_image = "/boot/vmlinux".to_owned();
    form.microvm.rootfs_image = "/var/lib/cordon/images/root.ext4".to_owned();
    form.microvm.vcpus = "0".to_owned();
    assert!(form.create_payload().is_err());
    form.microvm.vcpus = "2".to_owned();
    form.microvm.memory_mib = "64".to_owned();
    assert!(form.create_payload().is_err());
}
