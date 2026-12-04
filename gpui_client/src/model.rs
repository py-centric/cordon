//! Data model mirroring the Cordon control-plane sandbox API.

use serde::{Deserialize, Serialize};
use serde_json::Value;

/// Administrative sandbox lifecycle state.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum SandboxStatus {
    /// Definition is valid and ready to compile.
    #[default]
    Configured,
    /// Operator marked the sandbox running.
    Running,
    /// Operator stopped the sandbox.
    Stopped,
    /// Last operation failed.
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
    /// Optional Cordonfile/TOML/JSON content.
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
    pub microvm: Option<Value>,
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

/// Editable form state for creating or updating a sandbox.
#[derive(Debug, Clone)]
pub struct SandboxForm {
    /// Name field.
    pub name: String,
    /// Profile field.
    pub profile: String,
    /// Workspace field.
    pub workspace: String,
    /// Command field, space separated.
    pub command: String,
    /// Memory budget.
    pub memory_limit_mb: String,
    /// CPU quota percentage.
    pub cpu_quota_percent: String,
    /// Maximum tasks.
    pub pids_max: String,
    /// Optional Cordonfile content.
    pub config_content: String,
    /// Optional config format.
    pub config_format: String,
    /// MicroVM backend (`none`, `firecracker`, `qemu`).
    pub microvm_backend: String,
    /// MicroVM vCPU count.
    pub microvm_vcpus: String,
    /// MicroVM memory MiB.
    pub microvm_memory_mib: String,
    /// MicroVM disk mode.
    pub microvm_disk_mode: String,
}

impl Default for SandboxForm {
    fn default() -> Self {
        Self {
            name: "new-sandbox".to_owned(),
            profile: "ai-agent".to_owned(),
            workspace: ".".to_owned(),
            command: "/bin/bash --norc".to_owned(),
            memory_limit_mb: "2048".to_owned(),
            cpu_quota_percent: "200".to_owned(),
            pids_max: "512".to_owned(),
            config_content: String::new(),
            config_format: "cordonfile".to_owned(),
            microvm_backend: "none".to_owned(),
            microvm_vcpus: "2".to_owned(),
            microvm_memory_mib: "1024".to_owned(),
            microvm_disk_mode: "ephemeral-tmpfs".to_owned(),
        }
    }
}

impl SandboxForm {
    /// Builds a create/update JSON payload.
    pub fn payload(&self) -> Result<serde_json::Value, String> {
        if self.name.trim().is_empty() {
            return Err("name is required".to_owned());
        }
        if self.workspace.trim().is_empty() {
            return Err("workspace is required".to_owned());
        }
        let command: Vec<String> = self.command.split_whitespace().map(str::to_owned).collect();
        if command.is_empty() {
            return Err("command is required".to_owned());
        }
        let memory = parse_optional_u32("memory_limit_mb", &self.memory_limit_mb)?;
        let cpu = parse_optional_u32("cpu_quota_percent", &self.cpu_quota_percent)?;
        let pids = parse_optional_u32("pids_max", &self.pids_max)?;
        let mut payload = serde_json::json!({
            "name": self.name.trim(),
            "profile": self.profile.trim(),
            "workspace": self.workspace.trim(),
            "command": command,
            "memory_limit_mb": memory,
            "cpu_quota_percent": cpu,
            "pids_max": pids,
        });
        if !self.config_content.trim().is_empty() {
            payload["config_content"] = serde_json::Value::String(self.config_content.clone());
            payload["config_format"] = serde_json::Value::String(self.config_format.clone());
        }
        if self.microvm_backend != "none" {
            let vcpus = parse_optional_u32("microvm_vcpus", &self.microvm_vcpus)?;
            let memory_mib = parse_optional_u32("microvm_memory_mib", &self.microvm_memory_mib)?;
            payload["microvm"] = serde_json::json!({
                "backend": self.microvm_backend,
                "vcpus": vcpus,
                "memory_mib": memory_mib,
                "disk_mode": self.microvm_disk_mode,
            });
        }
        Ok(payload)
    }

    /// Populates the form from a stored record.
    #[must_use]
    pub fn from_record(record: &SandboxRecord) -> Self {
        let (backend, vcpus, memory_mib, disk_mode) = record.microvm.as_ref().map_or_else(
            || {
                (
                    "none".to_owned(),
                    "2".to_owned(),
                    "1024".to_owned(),
                    "ephemeral-tmpfs".to_owned(),
                )
            },
            |vm| {
                (
                    vm.get("backend")
                        .and_then(serde_json::Value::as_str)
                        .unwrap_or("none")
                        .to_owned(),
                    vm.get("vcpus")
                        .and_then(serde_json::Value::as_u64)
                        .unwrap_or(2)
                        .to_string(),
                    vm.get("memory_mib")
                        .and_then(serde_json::Value::as_u64)
                        .unwrap_or(1024)
                        .to_string(),
                    vm.get("disk_mode")
                        .and_then(serde_json::Value::as_str)
                        .unwrap_or("ephemeral-tmpfs")
                        .to_owned(),
                )
            },
        );
        Self {
            name: record.name.clone(),
            profile: record.profile.clone(),
            workspace: record.workspace.clone(),
            command: record.command.join(" "),
            memory_limit_mb: record.memory_limit_mb.unwrap_or(0).to_string(),
            cpu_quota_percent: record.cpu_quota_percent.unwrap_or(0).to_string(),
            pids_max: record.pids_max.unwrap_or(0).to_string(),
            config_content: record.config_content.clone().unwrap_or_default(),
            config_format: record
                .config_format
                .clone()
                .unwrap_or_else(|| "cordonfile".to_owned()),
            microvm_backend: backend,
            microvm_vcpus: vcpus,
            microvm_memory_mib: memory_mib,
            microvm_disk_mode: disk_mode,
        }
    }
}

fn parse_optional_u32(label: &str, value: &str) -> Result<Option<u32>, String> {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    trimmed
        .parse::<u32>()
        .map(Some)
        .map_err(|_| format!("{label} must be a non-negative integer"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn record() -> SandboxRecord {
        SandboxRecord {
            id: "id-1".to_owned(),
            name: "demo".to_owned(),
            profile: "ai-agent".to_owned(),
            workspace: ".".to_owned(),
            config_content: None,
            config_format: None,
            command: vec!["/bin/true".to_owned()],
            memory_limit_mb: Some(512),
            cpu_quota_percent: Some(100),
            pids_max: Some(64),
            microvm: Some(serde_json::json!({
                "backend": "firecracker",
                "vcpus": 1,
                "memory_mib": 256,
                "disk_mode": "ephemeral-tmpfs"
            })),
            status: SandboxStatus::Configured,
            last_error: None,
            created_at: "now".to_owned(),
            updated_at: "now".to_owned(),
        }
    }

    #[test]
    fn form_payload_round_trips_records_and_microvm_fields() {
        let form = SandboxForm::from_record(&record());
        assert_eq!(form.name, "demo");
        assert_eq!(form.microvm_backend, "firecracker");
        let payload = form.payload().unwrap_or_else(|e| panic!("payload: {e}"));
        assert_eq!(payload["name"], "demo");
        assert_eq!(payload["memory_limit_mb"], 512);
        assert_eq!(payload["microvm"]["backend"], "firecracker");
        assert_eq!(payload["microvm"]["vcpus"], 1);
    }

    #[test]
    fn form_rejects_missing_name_workspace_command_and_bad_numbers() {
        let mut form = SandboxForm::default();
        form.name.clear();
        assert!(form.payload().is_err());
        form.name = "x".to_owned();
        form.workspace.clear();
        assert!(form.payload().is_err());
        form.workspace = ".".to_owned();
        form.command.clear();
        assert!(form.payload().is_err());
        form.command = "true".to_owned();
        form.memory_limit_mb = "not-a-number".to_owned();
        assert!(form.payload().is_err());
    }

    #[test]
    fn status_labels_and_empty_microvm_are_stable() {
        assert_eq!(SandboxStatus::Configured.label(), "configured");
        assert_eq!(SandboxStatus::Running.label(), "running");
        assert_eq!(SandboxStatus::Stopped.label(), "stopped");
        assert_eq!(SandboxStatus::Error.label(), "error");
        let mut record = record();
        record.microvm = None;
        record.config_content = Some("FROM ai-agent".to_owned());
        let form = SandboxForm::from_record(&record);
        assert_eq!(form.microvm_backend, "none");
        assert_eq!(form.config_content, "FROM ai-agent");
    }
}
