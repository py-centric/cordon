//! Persistent sandbox definitions and CRUD operations for the control plane.

use std::collections::BTreeMap;
use std::path::Path;

use chrono::Utc;
use uuid::Uuid;

use crate::api::{CompileConfigRequest, CompileLaunchRequest, CordonControlPlane};
use crate::config::CordonEnvironmentConfig;
use crate::domain::{
    AuditEvent, EnforcementPlane, MicroVmSpec, RawMicroVmSpec, SandboxLaunchPlan, Severity, Verdict,
};
use crate::error::CordonError;
use crate::ports::AuditSinkPort;

mod store;

pub use store::SandboxStore;

pub use super::sandbox_models::{
    SandboxCreateRequest, SandboxRecord, SandboxStatus, SandboxUpdateRequest,
};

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
        if let Some(ref microvm) = req.microvm {
            validate_microvm(microvm)?;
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
        if let Some(ref microvm) = req.microvm {
            validate_microvm(microvm)?;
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
            if req.clear_config {
                record.config_content = None;
                record.config_format = None;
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
            if req.clear_memory_limit_mb {
                record.memory_limit_mb = None;
            } else if let Some(limit) = req.memory_limit_mb {
                record.memory_limit_mb = Some(limit);
            }
            if req.clear_cpu_quota_percent {
                record.cpu_quota_percent = None;
            } else if let Some(limit) = req.cpu_quota_percent {
                record.cpu_quota_percent = Some(limit);
            }
            if req.clear_pids_max {
                record.pids_max = None;
            } else if let Some(limit) = req.pids_max {
                record.pids_max = Some(limit);
            }
            if req.clear_microvm {
                record.microvm = None;
            } else if let Some(microvm) = req.microvm {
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

    /// Updates the runtime status without replacing the stored definition.
    pub fn set_sandbox_runtime_status(
        &self,
        id: &str,
        status: SandboxStatus,
        last_error: Option<String>,
    ) -> Result<(), CordonError> {
        let updated = self.sandboxes.with_records(|records| {
            let record = records.iter_mut().find(|record| record.id == id)?;
            record.status = status;
            record.last_error = last_error;
            record.updated_at = Utc::now().to_rfc3339();
            Some(record.clone())
        });
        if updated.is_none() {
            return Err(CordonError::InvalidInput(format!(
                "sandbox '{id}' not found"
            )));
        }
        self.sandboxes.persist(&self.list_sandboxes())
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

fn validate_microvm(raw: &RawMicroVmSpec) -> Result<(), CordonError> {
    let home = std::env::var("HOME").ok();
    MicroVmSpec::from_raw_with_home(raw, home.as_deref()).map(|_| ())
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
