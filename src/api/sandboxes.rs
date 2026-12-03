//! Persistent sandbox definitions and CRUD operations for the control plane.

use std::collections::BTreeMap;
use std::path::Path;

use chrono::Utc;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::api::{CompileConfigRequest, CompileLaunchRequest, CordonControlPlane};
use crate::config::CordonEnvironmentConfig;
use crate::domain::{
    AuditEvent, EnforcementPlane, RawMicroVmSpec, SandboxLaunchPlan, Severity, Verdict,
};
use crate::error::CordonError;
use crate::ports::AuditSinkPort;

mod store;

pub use store::SandboxStore;

/// Administrative lifecycle state of a stored sandbox definition.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum SandboxStatus {
    /// Definition is valid and ready to compile.
    #[default]
    Configured,
    /// An operator marked the sandbox as running.
    Running,
    /// An operator stopped the sandbox.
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
    /// New command.
    #[serde(default)]
    pub command: Option<Vec<String>>,
    /// New memory budget.
    #[serde(default)]
    pub memory_limit_mb: Option<u32>,
    /// New CPU quota.
    #[serde(default)]
    pub cpu_quota_percent: Option<u32>,
    /// New task limit.
    #[serde(default)]
    pub pids_max: Option<u32>,
    /// New MicroVM specification.
    #[serde(default)]
    pub microvm: Option<RawMicroVmSpec>,
    /// New administrative status.
    #[serde(default)]
    pub status: Option<SandboxStatus>,
}

impl CordonControlPlane {
    /// Returns a control plane backed by a persistent sandbox store.
    #[must_use]
    pub fn with_sandbox_store(mut self, store: SandboxStore) -> Self {
        self.sandboxes = store;
        self
    }

    /// Lists all stored sandboxes.
    #[must_use]
    pub fn list_sandboxes(&self) -> Vec<SandboxRecord> {
        self.sandboxes.with_records(|records| records.clone())
    }

    /// Gets one sandbox by id.
    pub fn get_sandbox(&self, id: &str) -> Result<SandboxRecord, CordonError> {
        self.sandboxes
            .with_records(|records| records.iter().find(|record| record.id == id).cloned())
            .ok_or_else(|| CordonError::InvalidInput(format!("sandbox '{id}' not found")))
    }

    /// Creates and persists a sandbox definition.
    pub fn create_sandbox(&self, req: SandboxCreateRequest) -> Result<SandboxRecord, CordonError> {
        validate_name(&req.name)?;
        self.get_profile(&req.profile)?;
        if req.workspace.trim().is_empty() {
            return Err(CordonError::InvalidInput(
                "sandbox workspace must not be empty".to_owned(),
            ));
        }
        let now = Utc::now().to_rfc3339();
        let record = SandboxRecord {
            id: Uuid::new_v4().to_string(),
            name: req.name,
            profile: req.profile,
            workspace: req.workspace,
            config_content: req.config_content,
            config_format: req.config_format,
            command: if req.command.is_empty() {
                vec!["/bin/bash".to_owned(), "--norc".to_owned()]
            } else {
                req.command
            },
            memory_limit_mb: req.memory_limit_mb,
            cpu_quota_percent: req.cpu_quota_percent,
            pids_max: req.pids_max,
            microvm: req.microvm,
            status: SandboxStatus::Configured,
            last_error: None,
            created_at: now.clone(),
            updated_at: now,
        };
        self.sandboxes.with_records(|records| {
            records.push(record.clone());
        });
        let snapshot = self.list_sandboxes();
        self.sandboxes.persist(&snapshot)?;
        self.record_event(audit_event(
            Verdict::Allow,
            &record.profile,
            format!("sandbox '{}' created", record.name),
            &record.id,
        ));
        Ok(record)
    }

    /// Updates a sandbox definition.
    pub fn update_sandbox(
        &self,
        id: &str,
        req: SandboxUpdateRequest,
    ) -> Result<SandboxRecord, CordonError> {
        if let Some(name) = &req.name {
            validate_name(name)?;
        }
        if let Some(profile) = &req.profile {
            self.get_profile(profile)?;
        }
        let updated = self.sandboxes.with_records(|records| {
            let record = records.iter_mut().find(|record| record.id == id)?;
            if let Some(name) = req.name {
                record.name = name;
            }
            if let Some(profile) = req.profile {
                record.profile = profile;
            }
            if let Some(workspace) = req.workspace {
                record.workspace = workspace;
            }
            if let Some(config) = req.config_content {
                record.config_content = Some(config);
            }
            if let Some(format) = req.config_format {
                record.config_format = Some(format);
            }
            if let Some(command) = req.command {
                record.command = command;
            }
            if let Some(limit) = req.memory_limit_mb {
                record.memory_limit_mb = Some(limit);
            }
            if let Some(limit) = req.cpu_quota_percent {
                record.cpu_quota_percent = Some(limit);
            }
            if let Some(limit) = req.pids_max {
                record.pids_max = Some(limit);
            }
            if let Some(microvm) = req.microvm {
                record.microvm = Some(microvm);
            }
            if let Some(status) = req.status {
                record.status = status;
            }
            record.last_error = None;
            record.updated_at = Utc::now().to_rfc3339();
            Some(record.clone())
        });
        let Some(updated) = updated else {
            return Err(CordonError::InvalidInput(format!(
                "sandbox '{id}' not found"
            )));
        };
        self.sandboxes.persist(&self.list_sandboxes())?;
        self.record_event(audit_event(
            Verdict::Allow,
            &updated.profile,
            format!("sandbox '{}' updated", updated.name),
            &updated.id,
        ));
        Ok(updated)
    }

    /// Deletes a sandbox definition.
    pub fn delete_sandbox(&self, id: &str) -> Result<SandboxRecord, CordonError> {
        let removed = self.sandboxes.with_records(|records| {
            let index = records.iter().position(|record| record.id == id)?;
            Some(records.remove(index))
        });
        let Some(removed) = removed else {
            return Err(CordonError::InvalidInput(format!(
                "sandbox '{id}' not found"
            )));
        };
        self.sandboxes.persist(&self.list_sandboxes())?;
        self.record_event(audit_event(
            Verdict::Block,
            &removed.profile,
            format!("sandbox '{}' deleted", removed.name),
            &removed.id,
        ));
        Ok(removed)
    }

    /// Compiles the stored sandbox definition into a 5-gate launch plan.
    pub fn compile_sandbox(&self, id: &str) -> Result<SandboxLaunchPlan, CordonError> {
        let record = self.get_sandbox(id)?;
        if let Some(content) = &record.config_content {
            let cfg = match record.config_format.as_deref().unwrap_or("cordonfile") {
                "toml" => CordonEnvironmentConfig::from_toml_str(content)?,
                "json" => CordonEnvironmentConfig::from_json_str(content)?,
                _ => CordonEnvironmentConfig::from_cordonfile_str(content)?,
            };
            let (_, plan) = cfg.compile_plan(
                Some(Path::new(&record.workspace)),
                &record.command,
                &[],
                &[],
                &[],
                &BTreeMap::new(),
            )?;
            return Ok(plan);
        }
        let req = CompileLaunchRequest {
            profile: record.profile.clone(),
            workspace: record.workspace.clone(),
            command: record.command.clone(),
            extra_masked_binaries: Vec::new(),
            extra_rw_paths: Vec::new(),
            vm: record.microvm.clone(),
        };
        let mut plan = self.compile_plan(&req)?;
        if let Some(limit) = record.memory_limit_mb {
            plan.resource_limits.memory_mb = limit;
        }
        if let Some(limit) = record.cpu_quota_percent {
            plan.resource_limits.cpu_quota_percent = limit;
        }
        if let Some(limit) = record.pids_max {
            plan.resource_limits.pids_max = limit;
        }
        Ok(plan)
    }
}

fn validate_name(name: &str) -> Result<(), CordonError> {
    let trimmed = name.trim();
    if trimmed.is_empty() || trimmed.len() > 128 {
        return Err(CordonError::InvalidInput(
            "sandbox name must be between 1 and 128 characters".to_owned(),
        ));
    }
    Ok(())
}

fn audit_event(verdict: Verdict, profile: &str, subject: String, sandbox_id: &str) -> AuditEvent {
    let mut details = BTreeMap::new();
    details.insert("sandbox_id".to_owned(), sandbox_id.to_owned());
    AuditEvent {
        event_id: Uuid::new_v4().to_string(),
        timestamp: Utc::now().to_rfc3339(),
        plane: EnforcementPlane::Bwrap,
        severity: if verdict == Verdict::Block {
            Severity::Warning
        } else {
            Severity::Info
        },
        verdict,
        profile: profile.to_owned(),
        subject,
        details,
    }
}

/// Compiles a stored sandbox through the config path (used by the API).
pub fn compile_config_for_sandbox(
    state: &CordonControlPlane,
    req: &CompileConfigRequest,
) -> Result<SandboxLaunchPlan, CordonError> {
    state.compile_config_plan(req)
}

#[cfg(test)]
mod tests;
