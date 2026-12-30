//! Persisted sandbox definitions and create/update payloads.

use serde::{Deserialize, Serialize};

use crate::domain::RawMicroVmSpec;

/// Administrative lifecycle state of a stored sandbox definition.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum SandboxStatus {
    /// Definition is valid and ready to compile.
    #[default]
    Configured,
    /// A live job is running.
    Running,
    /// The sandbox is not running.
    Stopped,
    /// The last operation failed.
    Error,
}

/// Persisted sandbox definition managed through `/api/v1/sandboxes`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SandboxRecord {
    /// Stable UUID.
    pub id: String,
    /// Human-readable name.
    pub name: String,
    /// Built-in workload profile slug.
    pub profile: String,
    /// Workspace path bound into the sandbox.
    pub workspace: String,
    /// Optional Cordonfile/TOML/JSON configuration content.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub config_content: Option<String>,
    /// Configuration format when `config_content` is present.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub config_format: Option<String>,
    /// Command executed inside the sandbox.
    pub command: Vec<String>,
    /// Optional memory budget in MiB.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub memory_limit_mb: Option<u32>,
    /// Optional CPU quota percentage.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cpu_quota_percent: Option<u32>,
    /// Optional maximum task count.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pids_max: Option<u32>,
    /// Optional Gate 3.5 MicroVM specification.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub microvm: Option<RawMicroVmSpec>,
    /// Administrative lifecycle state.
    pub status: SandboxStatus,
    /// Last operation error, when `status` is `error`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_error: Option<String>,
    /// Creation timestamp.
    pub created_at: String,
    /// Last update timestamp.
    pub updated_at: String,
}

/// Payload for creating a sandbox.
#[derive(Debug, Clone, Deserialize)]
pub struct SandboxCreateRequest {
    /// Human-readable name.
    pub name: String,
    /// Built-in profile slug.
    pub profile: String,
    /// Workspace path.
    pub workspace: String,
    /// Optional configuration content.
    #[serde(default)]
    pub config_content: Option<String>,
    /// Optional configuration format.
    #[serde(default)]
    pub config_format: Option<String>,
    /// Optional command override.
    #[serde(default)]
    pub command: Vec<String>,
    /// Optional memory budget in MiB.
    #[serde(default)]
    pub memory_limit_mb: Option<u32>,
    /// Optional CPU quota percentage.
    #[serde(default)]
    pub cpu_quota_percent: Option<u32>,
    /// Optional maximum task count.
    #[serde(default)]
    pub pids_max: Option<u32>,
    /// Optional MicroVM specification.
    #[serde(default)]
    pub microvm: Option<RawMicroVmSpec>,
}

/// Payload for updating a sandbox. Omitted fields are unchanged.
///
/// The `clear_*` flags make "remove this optional value" explicit, because JSON `null`
/// is indistinguishable from an omitted field once deserialized into `Option<T>`.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct SandboxUpdateRequest {
    /// New name.
    #[serde(default)]
    pub name: Option<String>,
    /// New profile slug.
    #[serde(default)]
    pub profile: Option<String>,
    /// New workspace.
    #[serde(default)]
    pub workspace: Option<String>,
    /// New configuration content.
    #[serde(default)]
    pub config_content: Option<String>,
    /// New configuration format.
    #[serde(default)]
    pub config_format: Option<String>,
    /// Remove the stored configuration content and format.
    #[serde(default)]
    pub clear_config: bool,
    /// New command.
    #[serde(default)]
    pub command: Option<Vec<String>>,
    /// New memory budget.
    #[serde(default)]
    pub memory_limit_mb: Option<u32>,
    /// Remove the memory budget.
    #[serde(default)]
    pub clear_memory_limit_mb: bool,
    /// New CPU quota.
    #[serde(default)]
    pub cpu_quota_percent: Option<u32>,
    /// Remove the CPU quota.
    #[serde(default)]
    pub clear_cpu_quota_percent: bool,
    /// New task limit.
    #[serde(default)]
    pub pids_max: Option<u32>,
    /// Remove the task limit.
    #[serde(default)]
    pub clear_pids_max: bool,
    /// New MicroVM specification.
    #[serde(default)]
    pub microvm: Option<RawMicroVmSpec>,
    /// Remove the MicroVM specification.
    #[serde(default)]
    pub clear_microvm: bool,
    /// New administrative status.
    #[serde(default)]
    pub status: Option<SandboxStatus>,
}
