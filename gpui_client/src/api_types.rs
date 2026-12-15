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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn response_types_decode_control_plane_payloads() {
        let job: Job = serde_json::from_value(serde_json::json!({
            "job_id": "job-1",
            "sandbox_id": "id-1",
            "status": "running",
            "pid": 42,
            "exit_code": null,
            "started_at": "now",
            "ended_at": null,
            "command": ["true"]
        }))
        .unwrap_or_else(|e| panic!("job: {e}"));
        assert_eq!(job.status, JobStatus::Running);
        assert_eq!(job.status.label(), "running");
        assert_eq!(job.pid, Some(42));

        let snapshot: SnapshotInfo = serde_json::from_value(serde_json::json!({
            "name": "warm-01",
            "directory": "/var/lib/cordon/snapshots/warm-01",
            "vm_state_bytes": 1,
            "memory_bytes": 2,
            "modified_at": null
        }))
        .unwrap_or_else(|e| panic!("snapshot: {e}"));
        assert_eq!(snapshot.name, "warm-01");

        let image: ImageInfo = serde_json::from_value(serde_json::json!({
            "kind": "kernel",
            "path": "/k",
            "name": "k",
            "size_bytes": 3
        }))
        .unwrap_or_else(|e| panic!("image: {e}"));
        assert_eq!(image.kind, "kernel");

        let profile: Profile = serde_json::from_value(serde_json::json!({
            "name": "ai-agent",
            "description": "demo",
            "filesystem_mode": "workspace",
            "network_mode": "inspected",
            "protect_git_dir": true
        }))
        .unwrap_or_else(|e| panic!("profile: {e}"));
        assert_eq!(profile.protect_git_dir, Some(true));

        let template: Template = serde_json::from_value(serde_json::json!({
            "slug": "opencode",
            "base_profile": "ai-agent",
            "summary": "demo",
            "default_filename": "Cordonfile"
        }))
        .unwrap_or_else(|e| panic!("template: {e}"));
        assert_eq!(template.slug, "opencode");

        let decision: PolicyDecision = serde_json::from_value(serde_json::json!({
            "verdict": "BLOCK",
            "status_code": 403,
            "reason": "denied",
            "matched_rule": "doh",
            "url": "https://1.1.1.1/dns-query",
            "method": "GET",
            "evaluation_latency_us": 7,
            "secret_fingerprint": null
        }))
        .unwrap_or_else(|e| panic!("decision: {e}"));
        assert_eq!(decision.verdict, "BLOCK");

        let metrics = Metrics::default();
        assert_eq!(metrics.profiles_total, 0);
        assert_eq!(metrics.audit_events_buffered, 0);
        assert_eq!(metrics.audit_events_blocked, 0);
        assert_eq!(metrics.jobs_running, 0);
    }
}
