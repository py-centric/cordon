use super::*;

#[test]
fn record_round_trips_full_microvm_and_status_labels() {
    let record: SandboxRecord = serde_json::from_value(serde_json::json!({
        "id": "id-1",
        "name": "demo",
        "profile": "ai-agent",
        "workspace": ".",
        "command": ["/bin/true"],
        "memory_limit_mb": 512,
        "cpu_quota_percent": 100,
        "pids_max": 64,
        "microvm": {
            "backend": "firecracker",
            "vcpus": 1,
            "memory_mib": 256,
            "disk_mode": "ephemeral-tmpfs",
            "kernel_image": "/boot/vmlinux",
            "rootfs_image": "/var/lib/cordon/images/root.ext4",
            "snapshot": null,
            "rate_limits": {"disk_iops": 5000, "disk_bandwidth_mib_s": 250}
        },
        "status": "running",
        "last_error": null,
        "created_at": "now",
        "updated_at": "now"
    }))
    .unwrap_or_else(|e| panic!("record: {e}"));
    assert_eq!(record.status.label(), "running");
    let vm = record.microvm.unwrap_or_default();
    assert_eq!(vm.backend, "firecracker");
    assert_eq!(vm.kernel_image.as_deref(), Some("/boot/vmlinux"));
    assert_eq!(vm.rate_limits.unwrap_or_default().disk_iops, Some(5000));
    assert_eq!(SandboxStatus::Configured.label(), "configured");
    assert_eq!(SandboxStatus::Stopped.label(), "stopped");
    assert_eq!(SandboxStatus::Error.label(), "error");
}

#[test]
fn empty_rate_limits_are_detected() {
    assert!(RateLimits::default().is_empty());
    assert!(
        !RateLimits {
            disk_iops: Some(1),
            ..RateLimits::default()
        }
        .is_empty()
    );
}
