//! JSON Schema for the complete serde configuration representation.

use serde_json::{Value, json};

/// Describes the JSON config format, not the legacy sectioned TOML syntax.
/// Default fields are enumerated from the serializer so new fields cannot go unnoticed.
pub fn build_schema() -> Value {
    let defaults =
        serde_json::to_value(crate::config::CordonEnvironmentConfig::default()).unwrap_or_default();
    let mut properties = serde_json::Map::new();
    if let Some(fields) = defaults.as_object() {
        for (key, value) in fields {
            let mut schema = match value {
                Value::String(_) => json!({"type": "string"}),
                Value::Array(_) => json!({"type": "array", "items": {"type": "string"}}),
                Value::Object(_) => {
                    json!({"type": "object", "additionalProperties": {"type": "string"}})
                }
                _ => json!({}),
            };
            schema["default"] = value.clone();
            properties.insert(key.clone(), schema);
        }
    }
    for key in [
        "protect_git_dir",
        "isolate_home_tmpfs",
        "enable_build_scratch",
    ] {
        properties.insert(
            key.to_owned(),
            json!({"type": ["boolean", "null"], "default": null}),
        );
    }
    for key in [
        "tmpfs_size_mb",
        "memory_limit_mb",
        "cpu_quota_percent",
        "pids_max",
    ] {
        properties.insert(
            key.to_owned(),
            json!({
                "type": ["integer", "null"], "minimum": 0, "maximum": u32::MAX, "default": null
            }),
        );
    }
    properties.insert(
        "description".to_owned(),
        json!({"type": ["string", "null"], "default": null}),
    );
    properties.insert(
        "filesystem_mode".to_owned(),
        json!({
            "enum": ["workspace_rw", "workspace_ro", "strict_ro", null], "default": null
        }),
    );
    properties.insert(
        "network_mode".to_owned(),
        json!({
            "enum": ["inspected", "allowlist_only", "direct", "none", null], "default": null
        }),
    );
    properties.insert(
        "vm".to_owned(),
        json!({"anyOf": [vm_schema(), {"type": "null"}]}),
    );
    json!({
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "title": "CordonEnvironmentConfig",
        "description": "Complete JSON configuration accepted by format=json. All fields are optional and use serde defaults. Host launch prerequisites are checked separately by compile/run.",
        "type": "object",
        "properties": properties
    })
}

/// Shared raw MicroVM schema used by OpenAPI and the standalone config schema.
pub fn vm_schema() -> Value {
    json!({
        "type": "object",
        "properties": {
            "backend": {"type": "string", "enum": ["native-bwrap", "qemu-microvm", "firecracker", "krun"]},
            "vcpus": {"type": ["integer", "null"], "minimum": 1, "maximum": 32},
            "memory_mib": {"type": ["integer", "null"], "minimum": 128, "maximum": 65536},
            "disk_mode": {"enum": ["virtio-fs-live", "ephemeral-tmpfs", "btrfs-cow-overlay", "snapshot-restore", null]},
            "kernel_image": {"type": ["string", "null"]},
            "rootfs_image": {"type": ["string", "null"]},
            "snapshot": {"type": ["string", "null"]},
            "rate_limits": {
                "type": ["object", "null"],
                "properties": {
                    "disk_iops": {"type": ["integer", "null"], "minimum": 0},
                    "disk_bandwidth_mib_s": {"type": ["integer", "null"], "minimum": 0},
                    "net_bandwidth_mbit_s": {"type": ["integer", "null"], "minimum": 0}
                }
            }
        }
    })
}
