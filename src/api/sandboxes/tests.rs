use super::*;
use crate::api::sandboxes::store::SandboxStore;

fn state() -> (CordonControlPlane, std::path::PathBuf) {
    let dir = std::env::temp_dir().join(format!("cordon-sandboxes-{}", Uuid::new_v4()));
    let path = dir.join("sandboxes.json");
    (
        CordonControlPlane::new().with_sandbox_store(SandboxStore::from_path(path.clone())),
        dir,
    )
}

fn create_req(name: &str) -> SandboxCreateRequest {
    SandboxCreateRequest {
        name: name.to_owned(),
        profile: "ai-agent".to_owned(),
        workspace: ".".to_owned(),
        config_content: None,
        config_format: None,
        command: vec!["true".to_owned()],
        memory_limit_mb: Some(512),
        cpu_quota_percent: Some(100),
        pids_max: Some(64),
        microvm: None,
    }
}

#[test]
fn sandbox_crud_persists_and_compiles_with_resource_limits() {
    let (state, dir) = state();
    let created = state
        .create_sandbox(create_req("demo"))
        .unwrap_or_else(|e| panic!("create: {e}"));
    assert_eq!(created.status, SandboxStatus::Configured);
    assert_eq!(state.list_sandboxes().len(), 1);

    let fetched = state
        .get_sandbox(&created.id)
        .unwrap_or_else(|e| panic!("get: {e}"));
    assert_eq!(fetched.name, "demo");

    let updated = state
        .update_sandbox(
            &created.id,
            SandboxUpdateRequest {
                name: Some("renamed".to_owned()),
                status: Some(SandboxStatus::Running),
                ..SandboxUpdateRequest::default()
            },
        )
        .unwrap_or_else(|e| panic!("update: {e}"));
    assert_eq!(updated.name, "renamed");
    assert_eq!(updated.status, SandboxStatus::Running);

    let plan = state
        .compile_sandbox(&created.id)
        .unwrap_or_else(|e| panic!("compile: {e}"));
    assert_eq!(plan.resource_limits.memory_mb, 512);
    assert_eq!(plan.resource_limits.cpu_quota_percent, 100);
    assert_eq!(plan.resource_limits.pids_max, 64);
    assert!(plan.bwrap_argv.iter().any(|arg| arg == "--size"));

    let removed = state
        .delete_sandbox(&created.id)
        .unwrap_or_else(|e| panic!("delete: {e}"));
    assert_eq!(removed.id, created.id);
    assert_eq!(state.list_sandboxes(), Vec::new());
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn sandbox_validation_and_missing_ids_fail_cleanly() {
    let (state, dir) = state();
    assert!(state.create_sandbox(create_req("")).is_err());
    assert!(state.get_sandbox("missing").is_err());
    assert!(state.delete_sandbox("missing").is_err());
    let mut bad = create_req("bad");
    bad.profile = "missing-profile".to_owned();
    assert!(state.create_sandbox(bad).is_err());
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn sandbox_store_reloads_persisted_records() {
    let dir = std::env::temp_dir().join(format!("cordon-sandboxes-reload-{}", Uuid::new_v4()));
    let path = dir.join("sandboxes.json");
    {
        let state =
            CordonControlPlane::new().with_sandbox_store(SandboxStore::from_path(path.clone()));
        state
            .create_sandbox(create_req("persisted"))
            .unwrap_or_else(|e| panic!("create: {e}"));
    }
    let reloaded = CordonControlPlane::new().with_sandbox_store(SandboxStore::from_path(path));
    let records = reloaded.list_sandboxes();
    assert_eq!(records.len(), 1);
    assert_eq!(records[0].name, "persisted");
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn sandbox_config_compile_and_full_update_cover_branches() {
    let (state, dir) = state();
    let mut req = create_req("config-sandbox");
    req.config_content = Some("FROM ai-agent\nCMD /bin/true\n".to_owned());
    req.config_format = Some("cordonfile".to_owned());
    let created = state
        .create_sandbox(req)
        .unwrap_or_else(|e| panic!("create: {e}"));
    let plan = state
        .compile_sandbox(&created.id)
        .unwrap_or_else(|e| panic!("compile: {e}"));
    assert_ne!(plan.bwrap_argv, Vec::<String>::new());

    let updated = state
        .update_sandbox(
            &created.id,
            SandboxUpdateRequest {
                profile: Some("untrusted-code".to_owned()),
                workspace: Some("/tmp".to_owned()),
                command: Some(vec!["/bin/echo".to_owned(), "ok".to_owned()]),
                memory_limit_mb: Some(256),
                cpu_quota_percent: Some(50),
                pids_max: Some(32),
                microvm: Some(
                    serde_json::from_value(serde_json::json!({
                        "backend": "qemu-microvm",
                        "vcpus": 1,
                        "memory_mib": 256,
                        "disk_mode": "virtio-fs-live",
                        "kernel_image": "/var/lib/cordon/kernels/test-vmlinux"
                    }))
                    .unwrap_or_else(|e| panic!("vm: {e}")),
                ),
                ..SandboxUpdateRequest::default()
            },
        )
        .unwrap_or_else(|e| panic!("update: {e}"));
    assert_eq!(updated.profile, "untrusted-code");
    assert!(updated.microvm.is_some());
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn explicit_clear_flags_remove_optional_state_without_touching_other_fields() {
    let (state, dir) = state();
    let mut req = create_req("clearable");
    req.config_content = Some("FROM ai-agent\nCMD /bin/true\n".to_owned());
    req.config_format = Some("cordonfile".to_owned());
    req.microvm = Some(
        serde_json::from_value(serde_json::json!({
            "backend": "firecracker",
            "vcpus": 1,
            "memory_mib": 256,
            "disk_mode": "ephemeral-tmpfs",
            "kernel_image": "/var/lib/cordon/kernels/test-vmlinux",
            "rootfs_image": "/var/lib/cordon/images/test-rootfs.ext4"
        }))
        .unwrap_or_else(|e| panic!("vm: {e}")),
    );
    let created = state
        .create_sandbox(req)
        .unwrap_or_else(|e| panic!("create: {e}"));

    let cleared = state
        .update_sandbox(
            &created.id,
            SandboxUpdateRequest {
                clear_config: true,
                clear_microvm: true,
                clear_memory_limit_mb: true,
                clear_cpu_quota_percent: true,
                clear_pids_max: true,
                ..SandboxUpdateRequest::default()
            },
        )
        .unwrap_or_else(|e| panic!("clear: {e}"));
    assert!(cleared.config_content.is_none());
    assert!(cleared.config_format.is_none());
    assert!(cleared.microvm.is_none());
    assert!(cleared.memory_limit_mb.is_none());
    assert!(cleared.cpu_quota_percent.is_none());
    assert!(cleared.pids_max.is_none());
    assert_eq!(cleared.name, "clearable");
    assert_eq!(cleared.command, vec!["true".to_owned()]);
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn runtime_status_updates_only_the_lifecycle_fields() {
    let (state, dir) = state();
    let created = state
        .create_sandbox(create_req("runtime"))
        .unwrap_or_else(|e| panic!("create: {e}"));
    state
        .set_sandbox_runtime_status(&created.id, SandboxStatus::Running, None)
        .unwrap_or_else(|e| panic!("status: {e}"));
    let running = state
        .get_sandbox(&created.id)
        .unwrap_or_else(|e| panic!("get: {e}"));
    assert_eq!(running.status, SandboxStatus::Running);
    assert_eq!(running.memory_limit_mb, Some(512));
    assert_eq!(running.workspace, ".");
    assert!(
        state
            .set_sandbox_runtime_status("missing", SandboxStatus::Error, None)
            .is_err()
    );
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn invalid_microvm_specs_are_rejected_before_persistence() {
    let (state, dir) = state();
    let mut req = create_req("bad-vm");
    req.microvm = Some(
        serde_json::from_value(serde_json::json!({
            "backend": "qemu-microvm",
            "disk_mode": "virtio-fs-live"
        }))
        .unwrap_or_else(|e| panic!("vm: {e}")),
    );
    assert!(state.create_sandbox(req).is_err());

    let created = state
        .create_sandbox(create_req("valid-vm"))
        .unwrap_or_else(|e| panic!("create: {e}"));
    let update = SandboxUpdateRequest {
        microvm: Some(
            serde_json::from_value(serde_json::json!({
                "backend": "firecracker",
                "disk_mode": "ephemeral-tmpfs"
            }))
            .unwrap_or_else(|e| panic!("vm: {e}")),
        ),
        ..SandboxUpdateRequest::default()
    };
    assert!(state.update_sandbox(&created.id, update).is_err());
    let _ = std::fs::remove_dir_all(dir);
}
