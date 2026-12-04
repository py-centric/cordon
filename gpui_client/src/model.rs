//! Data model and editable form state for the Cordon sandbox API.

use serde::{Deserialize, Serialize};

/// Supported MicroVM backends, using the server's wire vocabulary.
pub const BACKENDS: &[&str] = &["native-bwrap", "qemu-microvm", "firecracker", "krun"];
/// Supported disk modes.
pub const DISK_MODES: &[&str] = &[
    "virtio-fs-live",
    "ephemeral-tmpfs",
    "btrfs-cow-overlay",
    "snapshot-restore",
];
/// Supported configuration formats.
pub const CONFIG_FORMATS: &[&str] = &["cordonfile", "toml", "json"];

/// Administrative sandbox lifecycle state.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum SandboxStatus {
    /// Definition is valid and ready to compile.
    #[default]
    Configured,
    /// A job is running.
    Running,
    /// No job is running.
    Stopped,
    /// The last operation failed.
    Error,
}

impl SandboxStatus {
    /// Stable label for the UI.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Configured => "configured",
            Self::Running => "running",
            Self::Stopped => "stopped",
            Self::Error => "error",
        }
    }
}

/// Optional MicroVM I/O rate limits.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RateLimits {
    /// Disk IOPS.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub disk_iops: Option<u32>,
    /// Disk bandwidth in MiB/s.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub disk_bandwidth_mib_s: Option<u32>,
    /// Network bandwidth in Mbit/s.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub net_bandwidth_mbit_s: Option<u32>,
}

impl RateLimits {
    /// Returns true when no limit is configured.
    #[cfg(test)]
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.disk_iops.is_none()
            && self.disk_bandwidth_mib_s.is_none()
            && self.net_bandwidth_mbit_s.is_none()
    }
}

/// Typed MicroVM specification mirrored from the control plane.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct MicroVmSpec {
    /// Backend wire name.
    #[serde(default)]
    pub backend: String,
    /// Guest vCPUs.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vcpus: Option<u8>,
    /// Guest memory MiB.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub memory_mib: Option<u32>,
    /// Disk mode.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub disk_mode: Option<String>,
    /// Kernel image path.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kernel_image: Option<String>,
    /// Root filesystem image path.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rootfs_image: Option<String>,
    /// Snapshot name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub snapshot: Option<String>,
    /// Optional I/O rate limits.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rate_limits: Option<RateLimits>,
}

/// Persisted sandbox definition.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SandboxRecord {
    /// Stable UUID.
    pub id: String,
    /// Human-readable name.
    pub name: String,
    /// Built-in workload profile.
    pub profile: String,
    /// Workspace path.
    pub workspace: String,
    /// Optional Cordonfile content.
    #[serde(default)]
    pub config_content: Option<String>,
    /// Optional config format.
    #[serde(default)]
    pub config_format: Option<String>,
    /// Command executed inside the sandbox.
    pub command: Vec<String>,
    /// Memory budget in MiB.
    #[serde(default)]
    pub memory_limit_mb: Option<u32>,
    /// CPU quota percentage.
    #[serde(default)]
    pub cpu_quota_percent: Option<u32>,
    /// Maximum task count.
    #[serde(default)]
    pub pids_max: Option<u32>,
    /// Optional MicroVM specification.
    #[serde(default)]
    pub microvm: Option<MicroVmSpec>,
    /// Administrative status.
    pub status: SandboxStatus,
    /// Last error, if any.
    #[serde(default)]
    pub last_error: Option<String>,
    /// Creation timestamp.
    pub created_at: String,
    /// Update timestamp.
    pub updated_at: String,
}

#[cfg(test)]
#[path = "model_tests.rs"]
mod tests;
