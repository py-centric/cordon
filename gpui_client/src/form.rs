//! Editable sandbox form state, validation, and command-line parsing.

use crate::model::{BACKENDS, DISK_MODES, SandboxRecord};

/// Editable MicroVM form state.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MicroVmForm {
    /// Backend wire name.
    pub backend: String,
    /// vCPU count.
    pub vcpus: String,
    /// Memory MiB.
    pub memory_mib: String,
    /// Disk mode.
    pub disk_mode: String,
    /// Kernel image path.
    pub kernel_image: String,
    /// Root filesystem image path.
    pub rootfs_image: String,
    /// Snapshot name.
    pub snapshot: String,
    /// Disk IOPS.
    pub disk_iops: String,
    /// Disk bandwidth MiB/s.
    pub disk_bandwidth_mib_s: String,
    /// Network bandwidth Mbit/s.
    pub net_bandwidth_mbit_s: String,
}

/// Editable form state for creating or updating a sandbox.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SandboxForm {
    /// Name field.
    pub name: String,
    /// Profile field.
    pub profile: String,
    /// Workspace field.
    pub workspace: String,
    /// Command field, shell-like quoted syntax.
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
    /// Whether a MicroVM block is present.
    pub microvm_enabled: bool,
    /// MicroVM fields.
    pub microvm: MicroVmForm,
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
            microvm_enabled: false,
            microvm: MicroVmForm {
                backend: "firecracker".to_owned(),
                vcpus: "2".to_owned(),
                memory_mib: "1024".to_owned(),
                disk_mode: "ephemeral-tmpfs".to_owned(),
                ..MicroVmForm::default()
            },
        }
    }
}

impl SandboxForm {
    /// Builds a create payload.
    pub fn create_payload(&self) -> Result<serde_json::Value, String> {
        self.validate()?;
        let mut payload = self.base_payload()?;
        if !self.config_content.trim().is_empty() {
            payload["config_content"] = serde_json::Value::String(self.config_content.clone());
            payload["config_format"] = serde_json::Value::String(self.config_format.clone());
        }
        if self.microvm_enabled {
            payload["microvm"] = self.microvm_payload()?;
        }
        Ok(payload)
    }

    /// Builds an update payload with explicit clear flags for emptied optionals.
    pub fn update_payload(&self) -> Result<serde_json::Value, String> {
        self.validate()?;
        let mut payload = self.base_payload()?;
        payload["clear_memory_limit_mb"] =
            serde_json::Value::Bool(self.memory_limit_mb.trim().is_empty());
        payload["clear_cpu_quota_percent"] =
            serde_json::Value::Bool(self.cpu_quota_percent.trim().is_empty());
        payload["clear_pids_max"] = serde_json::Value::Bool(self.pids_max.trim().is_empty());
        payload["clear_config"] = serde_json::Value::Bool(self.config_content.trim().is_empty());
        if !self.config_content.trim().is_empty() {
            payload["config_content"] = serde_json::Value::String(self.config_content.clone());
            payload["config_format"] = serde_json::Value::String(self.config_format.clone());
        }
        payload["clear_microvm"] = serde_json::Value::Bool(!self.microvm_enabled);
        if self.microvm_enabled {
            payload["microvm"] = self.microvm_payload()?;
        }
        Ok(payload)
    }

    fn base_payload(&self) -> Result<serde_json::Value, String> {
        let command = parse_command_line(&self.command)?;
        let memory = parse_opt_u32("memory_limit_mb", &self.memory_limit_mb, 0, 1_048_576)?;
        let cpu = parse_opt_u32("cpu_quota_percent", &self.cpu_quota_percent, 0, 100_000)?;
        let pids = parse_opt_u32("pids_max", &self.pids_max, 0, 1_048_576)?;
        Ok(serde_json::json!({
            "name": self.name.trim(),
            "profile": self.profile.trim(),
            "workspace": self.workspace.trim(),
            "command": command,
            "memory_limit_mb": memory,
            "cpu_quota_percent": cpu,
            "pids_max": pids,
        }))
    }

    fn microvm_payload(&self) -> Result<serde_json::Value, String> {
        let vcpus = parse_opt_u32("microvm_vcpus", &self.microvm.vcpus, 1, 32)?;
        let memory = parse_opt_u32("microvm_memory_mib", &self.microvm.memory_mib, 128, 65_536)?;
        let rate_limits = self.rate_limits_payload()?;
        let mut value = serde_json::json!({
            "backend": self.microvm.backend.trim(),
            "vcpus": vcpus,
            "memory_mib": memory,
            "disk_mode": self.microvm.disk_mode.trim(),
        });
        set_optional(&mut value, "kernel_image", &self.microvm.kernel_image);
        set_optional(&mut value, "rootfs_image", &self.microvm.rootfs_image);
        set_optional(&mut value, "snapshot", &self.microvm.snapshot);
        if let Some(limits) = rate_limits {
            value["rate_limits"] = limits;
        }
        Ok(value)
    }

    fn rate_limits_payload(&self) -> Result<Option<serde_json::Value>, String> {
        let mut limits = serde_json::Map::new();
        for (key, value) in [
            ("disk_iops", &self.microvm.disk_iops),
            ("disk_bandwidth_mib_s", &self.microvm.disk_bandwidth_mib_s),
            ("net_bandwidth_mbit_s", &self.microvm.net_bandwidth_mbit_s),
        ] {
            if let Some(parsed) = parse_opt_u32(key, value, 0, u32::MAX)? {
                limits.insert(key.to_owned(), serde_json::Value::from(parsed));
            }
        }
        if limits.is_empty() {
            Ok(None)
        } else {
            Ok(Some(serde_json::Value::Object(limits)))
        }
    }

    /// Validates required fields and backend-specific MicroVM rules.
    pub fn validate(&self) -> Result<(), String> {
        if self.name.trim().is_empty() {
            return Err("name is required".to_owned());
        }
        if self.workspace.trim().is_empty() {
            return Err("workspace is required".to_owned());
        }
        if self.profile.trim().is_empty() {
            return Err("profile is required".to_owned());
        }
        if parse_command_line(&self.command)?.is_empty() {
            return Err("command is required".to_owned());
        }
        if self.microvm_enabled && !self.config_content.trim().is_empty() {
            return Err(
                "Cordonfile content takes precedence over the MicroVM block; clear one of them"
                    .to_owned(),
            );
        }
        if self.microvm_enabled {
            let backend = self.microvm.backend.trim();
            if !BACKENDS.contains(&backend) {
                return Err(format!("unknown MicroVM backend '{backend}'"));
            }
            if backend == "native-bwrap" {
                return Err("native-bwrap means no MicroVM block".to_owned());
            }
            let disk = self.microvm.disk_mode.trim();
            if !DISK_MODES.contains(&disk) {
                return Err(format!("unknown disk mode '{disk}'"));
            }
            match backend {
                "firecracker" if disk == "virtio-fs-live" => {
                    return Err("firecracker does not support virtio-fs-live".to_owned());
                }
                "qemu-microvm" if disk == "snapshot-restore" => {
                    return Err("snapshot-restore requires firecracker".to_owned());
                }
                "krun" if disk != "virtio-fs-live" => {
                    return Err("krun only supports virtio-fs-live".to_owned());
                }
                _ => {}
            }
            if backend != "krun" && self.microvm.kernel_image.trim().is_empty() {
                return Err("kernel_image is required for this backend".to_owned());
            }
            if disk != "virtio-fs-live"
                && disk != "snapshot-restore"
                && self.microvm.rootfs_image.trim().is_empty()
            {
                return Err("rootfs_image is required for block disk modes".to_owned());
            }
            if disk == "snapshot-restore" && self.microvm.snapshot.trim().is_empty() {
                return Err("snapshot is required for snapshot-restore".to_owned());
            }
            if disk != "snapshot-restore" && !self.microvm.snapshot.trim().is_empty() {
                return Err("snapshot is only valid with snapshot-restore".to_owned());
            }
        }
        Ok(())
    }

    /// Populates the form from a stored record without inventing zero quotas.
    #[must_use]
    pub fn from_record(record: &SandboxRecord) -> Self {
        let microvm_enabled = record.microvm.is_some();
        let vm = record.microvm.clone().unwrap_or_default();
        let backend = if vm.backend.trim().is_empty() {
            "firecracker".to_owned()
        } else {
            vm.backend
        };
        let disk_mode = vm.disk_mode.unwrap_or_else(|| match backend.as_str() {
            "qemu-microvm" | "krun" => "virtio-fs-live".to_owned(),
            _ => "ephemeral-tmpfs".to_owned(),
        });
        Self {
            name: record.name.clone(),
            profile: record.profile.clone(),
            workspace: record.workspace.clone(),
            command: join_command(&record.command),
            memory_limit_mb: record
                .memory_limit_mb
                .map(|v| v.to_string())
                .unwrap_or_default(),
            cpu_quota_percent: record
                .cpu_quota_percent
                .map(|v| v.to_string())
                .unwrap_or_default(),
            pids_max: record.pids_max.map(|v| v.to_string()).unwrap_or_default(),
            config_content: record.config_content.clone().unwrap_or_default(),
            config_format: record
                .config_format
                .clone()
                .unwrap_or_else(|| "cordonfile".to_owned()),
            microvm_enabled,
            microvm: MicroVmForm {
                backend,
                vcpus: vm.vcpus.map_or_else(|| "2".to_owned(), |v| v.to_string()),
                memory_mib: vm
                    .memory_mib
                    .map_or_else(|| "1024".to_owned(), |v| v.to_string()),
                disk_mode,
                kernel_image: vm.kernel_image.unwrap_or_default(),
                rootfs_image: vm.rootfs_image.unwrap_or_default(),
                snapshot: vm.snapshot.unwrap_or_default(),
                disk_iops: vm
                    .rate_limits
                    .as_ref()
                    .and_then(|l| l.disk_iops)
                    .map(|v| v.to_string())
                    .unwrap_or_default(),
                disk_bandwidth_mib_s: vm
                    .rate_limits
                    .as_ref()
                    .and_then(|l| l.disk_bandwidth_mib_s)
                    .map(|v| v.to_string())
                    .unwrap_or_default(),
                net_bandwidth_mbit_s: vm
                    .rate_limits
                    .as_ref()
                    .and_then(|l| l.net_bandwidth_mbit_s)
                    .map(|v| v.to_string())
                    .unwrap_or_default(),
            },
        }
    }
}

fn set_optional(value: &mut serde_json::Value, key: &str, raw: &str) {
    let trimmed = raw.trim();
    if !trimmed.is_empty() {
        value[key] = serde_json::Value::String(trimmed.to_owned());
    }
}

fn parse_opt_u32(label: &str, value: &str, min: u32, max: u32) -> Result<Option<u32>, String> {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    let parsed = trimmed
        .parse::<u32>()
        .map_err(|_| format!("{label} must be an integer"))?;
    if !(min..=max).contains(&parsed) {
        return Err(format!("{label} must be between {min} and {max}"));
    }
    Ok(Some(parsed))
}

/// Splits a shell-like command line while preserving quoted arguments.
pub fn parse_command_line(input: &str) -> Result<Vec<String>, String> {
    let mut args = Vec::new();
    let mut current = String::new();
    let mut quote = None;
    let mut escape = false;
    let mut started = false;
    for ch in input.chars() {
        if escape {
            current.push(ch);
            escape = false;
            started = true;
            continue;
        }
        match (quote, ch) {
            (Some('"'), '\\') => escape = true,
            (Some(q), c) if c == q => quote = None,
            (Some(_), c) => {
                current.push(c);
                started = true;
            }
            (None, '\'' | '"') => {
                quote = Some(ch);
                started = true;
            }
            (None, '\\') => escape = true,
            (None, c) if c.is_whitespace() => {
                if started {
                    args.push(std::mem::take(&mut current));
                    started = false;
                }
            }
            (None, c) => {
                current.push(c);
                started = true;
            }
        }
    }
    if escape {
        return Err("command ends with an escape".to_owned());
    }
    if quote.is_some() {
        return Err("command has an unterminated quote".to_owned());
    }
    if started {
        args.push(current);
    }
    Ok(args)
}

/// Joins command arguments with minimal shell quoting.
#[must_use]
pub fn join_command(args: &[String]) -> String {
    args.iter()
        .map(|arg| {
            if arg.is_empty()
                || arg
                    .chars()
                    .any(|c| c.is_whitespace() || c == '"' || c == '\\')
            {
                format!("\"{}\"", arg.replace('\\', "\\\\").replace('"', "\\\""))
            } else {
                arg.clone()
            }
        })
        .collect::<Vec<_>>()
        .join(" ")
}

#[cfg(test)]
#[path = "form_tests.rs"]
mod tests;
