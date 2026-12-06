use super::*;
use crate::api::sandbox_models::{SandboxCreateRequest, SandboxRecord};
use crate::domain::RawMicroVmSpec;

fn create(state: &CordonControlPlane, microvm: Option<RawMicroVmSpec>) -> SandboxRecord {
    state
        .create_sandbox(SandboxCreateRequest {
            name: "runtime-test".to_owned(),
            profile: "ai-agent".to_owned(),
            workspace: ".".to_owned(),
            config_content: None,
            config_format: None,
            command: vec!["/bin/true".to_owned()],
            memory_limit_mb: Some(128),
            cpu_quota_percent: Some(50),
            pids_max: Some(32),
            microvm,
        })
        .unwrap_or_else(|e| panic!("create: {e}"))
}

fn job(status: JobStatus) -> SandboxJob {
    SandboxJob {
        job_id: "job-1".to_owned(),
        sandbox_id: "sandbox-1".to_owned(),
        status,
        pid: Some(42),
        exit_code: Some(1),
        started_at: "now".to_owned(),
        ended_at: None,
        command: vec!["cordon".to_owned(), "run".to_owned()],
        kind: super::super::jobs::JobKind::Run,
        snapshot_name: None,
    }
}

#[test]
fn runtime_accessors_and_validation_cover_empty_state() {
    let state = CordonControlPlane::new();
    assert!(state.sandbox_job("missing").is_none());
    assert_eq!(state.sandbox_logs("missing", 10), Vec::<String>::new());
    assert_eq!(state.all_jobs(), Vec::<SandboxJob>::new());
    assert_eq!(state.running_jobs(), 0);
    assert!(state.stop_sandbox("missing").is_err());
    assert!(state.list_snapshots().is_ok());
    assert!(state.delete_snapshot("Invalid Name").is_err());
}

#[test]
fn snapshot_creation_rejects_missing_and_incompatible_microvms() {
    let state = CordonControlPlane::new();
    let plain = create(&state, None);
    assert!(state.create_snapshot(&plain.id, "warm-01").is_err());

    let qemu = create(
        &state,
        Some(
            serde_json::from_value(serde_json::json!({
                "backend": "qemu-microvm",
                "vcpus": 1,
                "memory_mib": 256,
                "disk_mode": "virtio-fs-live",
                "kernel_image": "/var/lib/cordon/kernels/test-vmlinux"
            }))
            .unwrap_or_else(|e| panic!("vm: {e}")),
        ),
    );
    assert!(state.create_snapshot(&qemu.id, "warm-01").is_err());

    let restoring = create(
        &state,
        Some(
            serde_json::from_value(serde_json::json!({
                "backend": "firecracker",
                "vcpus": 1,
                "memory_mib": 256,
                "disk_mode": "snapshot-restore",
                "snapshot": "warm-01",
                "kernel_image": "/var/lib/cordon/kernels/test-vmlinux"
            }))
            .unwrap_or_else(|e| panic!("vm: {e}")),
        ),
    );
    assert!(state.create_snapshot(&restoring.id, "warm-01").is_err());

    let firecracker = create(
        &state,
        Some(
            serde_json::from_value(serde_json::json!({
                "backend": "firecracker",
                "vcpus": 1,
                "memory_mib": 256,
                "disk_mode": "ephemeral-tmpfs",
                "kernel_image": "/var/lib/cordon/kernels/test-vmlinux",
                "rootfs_image": "/var/lib/cordon/images/test-rootfs.ext4"
            }))
            .unwrap_or_else(|e| panic!("vm: {e}")),
        ),
    );
    assert!(state.create_snapshot(&firecracker.id, "warm-01").is_err());
    assert!(state.create_snapshot(&firecracker.id, "Bad Name").is_err());
}

#[test]
fn job_callback_maps_terminal_states_onto_sandbox_status() {
    let state = CordonControlPlane::new();
    let sandbox = create(&state, None);
    let callback = state.job_callback(sandbox.id.clone());
    callback(job(JobStatus::Running));
    assert_eq!(
        state
            .get_sandbox(&sandbox.id)
            .unwrap_or_else(|e| panic!("get: {e}"))
            .status,
        SandboxStatus::Running
    );
    callback(job(JobStatus::Exited));
    assert_eq!(
        state
            .get_sandbox(&sandbox.id)
            .unwrap_or_else(|e| panic!("get: {e}"))
            .status,
        SandboxStatus::Stopped
    );
    callback(job(JobStatus::Stopped));
    assert_eq!(
        state
            .get_sandbox(&sandbox.id)
            .unwrap_or_else(|e| panic!("get: {e}"))
            .status,
        SandboxStatus::Stopped
    );
    callback(job(JobStatus::Failed));
    let failed = state
        .get_sandbox(&sandbox.id)
        .unwrap_or_else(|e| panic!("get: {e}"));
    assert_eq!(failed.status, SandboxStatus::Error);
    assert!(failed.last_error.is_some());
}
