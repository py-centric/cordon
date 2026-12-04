//! Control-plane API response types.

use serde::{Deserialize, Serialize};

/// Sandbox job lifecycle.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum JobStatus {
    /// Job is running.
    Running,
    /// Job exited successfully.
    Exited,
    /// Job failed.
    Failed,
    /// Job was stopped.
    Stopped,
}

impl JobStatus {
    /// Stable label.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Running => "running",
            Self::Exited => "exited",
            Self::Failed => "failed",
            Self::Stopped => "stopped",
        }
    }
}

/// Sandbox job view.
#[derive(Debug, Clone, Deserialize)]
pub struct Job {
    /// Job id.
    pub job_id: String,
    /// Sandbox id.
    pub sandbox_id: String,
    /// Status.
    pub status: JobStatus,
    /// PID.
    pub pid: Option<u32>,
    /// Exit code.
    pub exit_code: Option<i32>,
    /// Started timestamp.
    pub started_at: String,
    /// Ended timestamp.
    pub ended_at: Option<String>,
    /// Command line.
    #[serde(default)]
    pub command: Vec<String>,
}

/// Named snapshot.
#[derive(Debug, Clone, Deserialize)]
pub struct SnapshotInfo {
    /// Snapshot name.
    pub name: String,
    /// Directory.
    pub directory: String,
    /// vm.snap size.
    pub vm_state_bytes: u64,
    /// vm.mem size.
    pub memory_bytes: u64,
    /// Modified timestamp.
    pub modified_at: Option<String>,
}

/// Kernel or rootfs image.
#[derive(Debug, Clone, Deserialize)]
pub struct ImageInfo {
    /// `kernel` or `rootfs`.
    pub kind: String,
    /// Path.
    pub path: String,
    /// File name.
    pub name: String,
    /// Size.
    pub size_bytes: u64,
}

/// Workload profile summary.
#[derive(Debug, Clone, Deserialize)]
pub struct Profile {
    /// Profile slug.
    pub name: String,
    /// Description.
    #[serde(default)]
    pub description: String,
    /// Filesystem mode.
    #[serde(default)]
    pub filesystem_mode: Option<String>,
    /// Network mode.
    #[serde(default)]
    pub network_mode: Option<String>,
    /// Git read-only protection.
    #[serde(default)]
    pub protect_git_dir: Option<bool>,
}

/// Reproducible template summary.
#[derive(Debug, Clone, Deserialize)]
pub struct Template {
    /// Template slug.
    pub slug: String,
    /// Base profile.
    pub base_profile: String,
    /// Summary.
    pub summary: String,
    /// Recommended filename.
    pub default_filename: String,
}

/// L7 policy decision.
#[derive(Debug, Clone, Deserialize)]
pub struct PolicyDecision {
    /// Verdict (`ALLOW`, `BLOCK`, `AUDIT`).
    pub verdict: String,
    /// HTTP status returned to the client.
    pub status_code: u16,
    /// Human-readable reason.
    pub reason: String,
    /// Matched rule.
    pub matched_rule: String,
    /// Evaluated URL.
    pub url: String,
    /// Evaluated method.
    pub method: String,
    /// Evaluation latency in microseconds.
    pub evaluation_latency_us: u64,
    /// Optional secret fingerprint.
    pub secret_fingerprint: Option<String>,
}

/// Parsed control-plane metrics.
#[derive(Debug, Clone, Copy, Default)]
pub struct Metrics {
    /// Registered profiles.
    pub profiles_total: u64,
    /// Buffered audit events.
    pub audit_events_buffered: u64,
    /// Blocked audit events.
    pub audit_events_blocked: u64,
    /// Active jobs.
    pub jobs_running: u64,
}
