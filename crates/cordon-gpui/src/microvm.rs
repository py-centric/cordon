#![forbid(unsafe_code)]
//! MicroVM Manager state, configuration, lifecycle actions, and custom L7
//! egress allowlist editor/evaluator for `cordon-gpui`.

use std::process::{Command, Stdio};

use serde::{Deserialize, Serialize};

use crate::model::{
    EgressAction, EgressEvalResult, EgressRule, SandboxProfile, evaluate_egress_url,
};

/// Bounds for MicroVM vCPU and memory configuration.
pub const MIN_VCPU: u8 = 1;
pub const MAX_VCPU: u8 = 16;
pub const MIN_RAM_MIB: u32 = 256;
pub const MAX_RAM_MIB: u32 = 16384;

/// Lifecycle state of a managed MicroVM instance.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
pub enum MicroVmStatus {
    Stopped,
    Running,
    Failed,
}

impl MicroVmStatus {
    pub fn label(self) -> &'static str {
        match self {
            Self::Stopped => "STOPPED",
            Self::Running => "RUNNING",
            Self::Failed => "FAILED",
        }
    }
}

/// Hardware and image configuration for a Cordon Gate 3.5 MicroVM.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct MicroVmConfig {
    pub name: String,
    pub vcpus: u8,
    pub ram_mib: u32,
    pub kernel_path: String,
    pub rootfs_path: String,
    pub vsock_cid: u32,
}

impl Default for MicroVmConfig {
    fn default() -> Self {
        Self {
            name: "cordon-vm-01".to_string(),
            vcpus: 2,
            ram_mib: 1024,
            kernel_path: "/var/lib/cordon/vmlinux".to_string(),
            rootfs_path: "/var/lib/cordon/rootfs.ext4".to_string(),
            vsock_cid: 3,
        }
    }
}

impl MicroVmConfig {
    /// Validate configuration bounds and non-empty image paths.
    pub fn validate(&self) -> Result<(), String> {
        if self.name.trim().is_empty() {
            return Err("MicroVM name cannot be empty".to_string());
        }
        if !(MIN_VCPU..=MAX_VCPU).contains(&self.vcpus) {
            return Err(format!(
                "vCPU count {} out of range ({MIN_VCPU}..={MAX_VCPU})",
                self.vcpus
            ));
        }
        if !(MIN_RAM_MIB..=MAX_RAM_MIB).contains(&self.ram_mib) {
            return Err(format!(
                "RAM {} MiB out of range ({MIN_RAM_MIB}..={MAX_RAM_MIB})",
                self.ram_mib
            ));
        }
        if self.kernel_path.trim().is_empty() {
            return Err("kernel path cannot be empty".to_string());
        }
        if self.rootfs_path.trim().is_empty() {
            return Err("rootfs path cannot be empty".to_string());
        }
        Ok(())
    }

    /// Build the CLI arguments used to launch this MicroVM via `cordon`.
    pub fn launch_args(&self, allowlist: &[String]) -> Vec<String> {
        let mut args = vec![
            "run".to_string(),
            "--profile".to_string(),
            "microvm".to_string(),
            "--mem-mib".to_string(),
            self.ram_mib.to_string(),
            "--env".to_string(),
            format!("CORDON_VM_NAME={}", self.name),
            "--env".to_string(),
            format!("CORDON_VM_VCPUS={}", self.vcpus),
            "--env".to_string(),
            format!("CORDON_VM_KERNEL={}", self.kernel_path),
            "--env".to_string(),
            format!("CORDON_VM_ROOTFS={}", self.rootfs_path),
        ];
        if !allowlist.is_empty() {
            args.push("--env".to_string());
            args.push(format!("CORDON_EGRESS_ALLOW={}", allowlist.join(",")));
        }
        args.push("--".to_string());
        args.push("/bin/sh".to_string());
        args.push("-c".to_string());
        args.push("uname -a && id".to_string());
        args
    }

    /// Render a human-readable CLI preview string.
    pub fn launch_command_preview(&self, allowlist: &[String]) -> String {
        format!("cordon {}", self.launch_args(allowlist).join(" "))
    }
}

/// Tracked MicroVM instance shown in the MicroVM Manager tab.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct MicroVmInstance {
    pub id: String,
    pub config: MicroVmConfig,
    pub status: MicroVmStatus,
    pub pid: Option<u32>,
    pub last_event: String,
}

/// Which text field in the MicroVM Manager currently receives keyboard input.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MicroVmField {
    None,
    KernelPath,
    RootfsPath,
    AllowlistInput,
    TestUrlInput,
}

/// Complete state for the MicroVM Manager tab.
#[derive(Debug, Clone)]
pub struct MicroVmState {
    pub config: MicroVmConfig,
    pub instances: Vec<MicroVmInstance>,
    pub selected_instance: usize,
    pub active_field: MicroVmField,
    pub custom_allowlist: Vec<String>,
    pub allowlist_input: String,
    pub test_url_input: String,
    pub last_eval: Option<EgressEvalResult>,
    pub inspect_report: String,
    pub log_lines: Vec<String>,
}

impl Default for MicroVmState {
    fn default() -> Self {
        Self::new()
    }
}

impl MicroVmState {
    pub fn new() -> Self {
        let default_cfg = MicroVmConfig::default();
        let preset_ai = MicroVmConfig {
            name: "ai-agent-vm".to_string(),
            vcpus: 4,
            ram_mib: 2048,
            kernel_path: "/var/lib/cordon/vmlinux".to_string(),
            rootfs_path: "/var/lib/cordon/ai-agent-rootfs.ext4".to_string(),
            vsock_cid: 4,
        };
        let preset_ci = MicroVmConfig {
            name: "ci-runner-vm".to_string(),
            vcpus: 4,
            ram_mib: 4096,
            kernel_path: "/var/lib/cordon/vmlinux".to_string(),
            rootfs_path: "/var/lib/cordon/ci-runner-rootfs.ext4".to_string(),
            vsock_cid: 5,
        };

        let instances = vec![
            MicroVmInstance {
                id: "vm-01".to_string(),
                config: default_cfg.clone(),
                status: MicroVmStatus::Stopped,
                pid: None,
                last_event: "Profile ready (fail-closed KVM/Firecracker boundary)".to_string(),
            },
            MicroVmInstance {
                id: "vm-02".to_string(),
                config: preset_ai,
                status: MicroVmStatus::Stopped,
                pid: None,
                last_event: "Profile ready (AI Agent isolated vsock proxy)".to_string(),
            },
            MicroVmInstance {
                id: "vm-03".to_string(),
                config: preset_ci,
                status: MicroVmStatus::Stopped,
                pid: None,
                last_event: "Profile ready (Ephemeral CI MicroVM)".to_string(),
            },
        ];

        let mut state = Self {
            config: default_cfg,
            instances,
            selected_instance: 0,
            active_field: MicroVmField::None,
            custom_allowlist: vec![
                "api.github.com".to_string(),
                "crates.io".to_string(),
                "pypi.org".to_string(),
            ],
            allowlist_input: String::new(),
            test_url_input: "https://api.github.com/repos/py-centric/cordon".to_string(),
            last_eval: None,
            inspect_report: String::new(),
            log_lines: vec![
                "MicroVM Manager ready. Configure vCPU, RAM, kernel/rootfs, and L7 allowlist."
                    .to_string(),
            ],
        };
        state.evaluate_test_url(true);
        state.inspect_selected();
        state
    }

    pub fn select_instance(&mut self, idx: usize) {
        if let Some(inst) = self.instances.get(idx) {
            self.selected_instance = idx;
            self.config = inst.config.clone();
            self.inspect_selected();
        }
    }

    pub fn adjust_vcpus(&mut self, delta: i8) {
        let next = i16::from(self.config.vcpus) + i16::from(delta);
        self.config.vcpus = next.clamp(i16::from(MIN_VCPU), i16::from(MAX_VCPU)) as u8;
        self.sync_selected_config();
    }

    pub fn adjust_ram_mib(&mut self, delta: i32) {
        let next = (self.config.ram_mib as i64) + i64::from(delta);
        self.config.ram_mib = next.clamp(i64::from(MIN_RAM_MIB), i64::from(MAX_RAM_MIB)) as u32;
        self.sync_selected_config();
    }

    fn sync_selected_config(&mut self) {
        if let Some(inst) = self.instances.get_mut(self.selected_instance) {
            inst.config = self.config.clone();
        }
    }

    pub fn push_char_to_active_field(&mut self, s: &str) {
        match self.active_field {
            MicroVmField::KernelPath => {
                self.config.kernel_path.push_str(s);
                self.sync_selected_config();
            }
            MicroVmField::RootfsPath => {
                self.config.rootfs_path.push_str(s);
                self.sync_selected_config();
            }
            MicroVmField::AllowlistInput => self.allowlist_input.push_str(s),
            MicroVmField::TestUrlInput => self.test_url_input.push_str(s),
            MicroVmField::None => {}
        }
    }

    pub fn backspace_active_field(&mut self) {
        match self.active_field {
            MicroVmField::KernelPath => {
                self.config.kernel_path.pop();
                self.sync_selected_config();
            }
            MicroVmField::RootfsPath => {
                self.config.rootfs_path.pop();
                self.sync_selected_config();
            }
            MicroVmField::AllowlistInput => {
                self.allowlist_input.pop();
            }
            MicroVmField::TestUrlInput => {
                self.test_url_input.pop();
            }
            MicroVmField::None => {}
        }
    }

    /// Add a normalized host pattern to the MicroVM L7 egress allowlist.
    pub fn add_allowlist_entry(&mut self, raw: &str) -> Result<String, String> {
        let cleaned = raw
            .trim()
            .strip_prefix("https://")
            .or_else(|| raw.trim().strip_prefix("http://"))
            .unwrap_or(raw.trim())
            .split('/')
            .next()
            .unwrap_or("")
            .to_ascii_lowercase();
        if cleaned.is_empty() || cleaned.contains(char::is_whitespace) {
            return Err("enter a valid host or wildcard pattern (e.g. *.github.com)".to_string());
        }
        if self.custom_allowlist.iter().any(|h| h == &cleaned) {
            return Err(format!("'{cleaned}' is already in the allowlist"));
        }
        self.custom_allowlist.push(cleaned.clone());
        self.allowlist_input.clear();
        self.push_log(format!("Added L7 allowlist host: {cleaned}"));
        Ok(cleaned)
    }

    /// Remove an allowlist entry by index.
    pub fn remove_allowlist_entry(&mut self, idx: usize) -> Option<String> {
        if idx < self.custom_allowlist.len() {
            let removed = self.custom_allowlist.remove(idx);
            self.push_log(format!("Removed L7 allowlist host: {removed}"));
            Some(removed)
        } else {
            None
        }
    }

    /// Combine baseline MicroVM deny rules (IMDS, RFC1918, loopback) with custom allowlist rules.
    pub fn effective_egress_rules(&self) -> Vec<EgressRule> {
        let mut rules: Vec<EgressRule> = SandboxProfile::MicroVm
            .default_egress_rules()
            .into_iter()
            .filter(|r| r.action == EgressAction::Deny)
            .collect();

        for (idx, host) in self.custom_allowlist.iter().enumerate() {
            rules.push(EgressRule {
                id: format!("vm-allow-{}", idx + 1),
                action: EgressAction::Allow,
                host_pattern: host.clone(),
                port: Some(443),
                reason: "MicroVM L7 allowlist entry (HTTPS 443)".to_string(),
            });
        }
        rules
    }

    /// Evaluate `test_url_input` against the MicroVM effective egress rules.
    pub fn evaluate_test_url(&mut self, gate4_enabled: bool) -> EgressEvalResult {
        let rules = self.effective_egress_rules();
        let result = evaluate_egress_url(&self.test_url_input, &rules, gate4_enabled);
        self.last_eval = Some(result.clone());
        result
    }

    /// Launch the selected MicroVM (dry-run preview or live `cordon` CLI spawn).
    pub fn launch_selected(&mut self, dry_run: bool) -> Result<String, String> {
        self.launch_selected_with_program("cordon", dry_run)
    }

    /// Launch the selected MicroVM using a configurable CLI binary name.
    pub fn launch_selected_with_program(
        &mut self,
        program: &str,
        dry_run: bool,
    ) -> Result<String, String> {
        self.config.validate()?;
        let preview = self.config.launch_command_preview(&self.custom_allowlist);
        if dry_run {
            if let Some(inst) = self.instances.get_mut(self.selected_instance) {
                inst.config = self.config.clone();
                inst.status = MicroVmStatus::Running;
                inst.pid = Some(0);
                inst.last_event = format!("DRY-RUN LAUNCH: {preview}");
            }
            let msg = format!("DRY-RUN MicroVM '{}': {preview}", self.config.name);
            self.push_log(msg.clone());
            self.inspect_selected();
            return Ok(msg);
        }

        let args = self.config.launch_args(&self.custom_allowlist);
        match Command::new(program)
            .args(&args)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
        {
            Ok(child) => {
                let pid = child.id();
                if let Some(inst) = self.instances.get_mut(self.selected_instance) {
                    inst.config = self.config.clone();
                    inst.status = MicroVmStatus::Running;
                    inst.pid = Some(pid);
                    inst.last_event = format!("Launched via {program} CLI (PID {pid})");
                }
                let msg = format!("Launched MicroVM '{}' (PID {pid})", self.config.name);
                self.push_log(msg.clone());
                self.inspect_selected();
                Ok(msg)
            }
            Err(err) => {
                if let Some(inst) = self.instances.get_mut(self.selected_instance) {
                    inst.status = MicroVmStatus::Failed;
                    inst.pid = None;
                    inst.last_event = format!("Spawn failed: {err}");
                }
                let msg = format!(
                    "Failed to spawn MicroVM '{}': {err} (cmd: {preview})",
                    self.config.name
                );
                self.push_log(msg.clone());
                self.inspect_selected();
                Err(msg)
            }
        }
    }

    /// Stop the selected MicroVM instance.
    pub fn stop_selected(&mut self) -> String {
        let Some(inst) = self.instances.get_mut(self.selected_instance) else {
            return "No MicroVM instance selected".to_string();
        };
        let prev_pid = inst.pid;
        inst.status = MicroVmStatus::Stopped;
        inst.pid = None;
        let msg = match prev_pid {
            Some(pid) if pid > 0 => {
                let _ = Command::new("kill")
                    .args(["-TERM", &pid.to_string()])
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .status();
                format!(
                    "Stopped MicroVM '{}' (sent SIGTERM to PID {pid})",
                    inst.config.name
                )
            }
            _ => format!("Stopped MicroVM '{}' (marked inactive)", inst.config.name),
        };
        inst.last_event = msg.clone();
        self.push_log(msg.clone());
        self.inspect_selected();
        msg
    }

    /// Build a structured JSON inspection summary for the selected MicroVM.
    pub fn inspect_selected(&mut self) -> String {
        let Some(inst) = self.instances.get(self.selected_instance) else {
            self.inspect_report = "No MicroVM selected.".to_string();
            return self.inspect_report.clone();
        };
        let payload = serde_json::json!({
            "id": inst.id,
            "name": inst.config.name,
            "status": inst.status.label(),
            "pid": inst.pid,
            "vcpus": inst.config.vcpus,
            "ram_mib": inst.config.ram_mib,
            "kernel_path": inst.config.kernel_path,
            "rootfs_path": inst.config.rootfs_path,
            "vsock_cid": inst.config.vsock_cid,
            "allowlist": self.custom_allowlist,
            "cli_preview": inst.config.launch_command_preview(&self.custom_allowlist),
        });
        self.inspect_report = serde_json::to_string_pretty(&payload)
            .unwrap_or_else(|_| "failed to render inspection JSON".to_string());
        self.inspect_report.clone()
    }

    pub fn push_log(&mut self, msg: String) {
        self.log_lines.push(msg);
        if self.log_lines.len() > 200 {
            let excess = self.log_lines.len() - 200;
            self.log_lines.drain(0..excess);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_microvm_config_bounds() {
        let mut cfg = MicroVmConfig::default();
        assert!(cfg.validate().is_ok());

        cfg.name = "  ".to_string();
        assert!(cfg.validate().is_err());

        cfg.name = "vm-ok".to_string();
        cfg.vcpus = 0;
        assert!(cfg.validate().is_err());

        cfg.vcpus = 2;
        cfg.ram_mib = 128;
        assert!(cfg.validate().is_err());

        cfg.ram_mib = 1024;
        cfg.kernel_path.clear();
        assert!(cfg.validate().is_err());

        cfg.kernel_path = "/var/lib/cordon/vmlinux".to_string();
        cfg.rootfs_path.clear();
        assert!(cfg.validate().is_err());
    }

    #[test]
    fn adjusts_resources_and_edits_fields() {
        let mut state = MicroVmState::default();
        assert_eq!(state.instances.len(), 3);
        state.select_instance(1);
        assert_eq!(state.config.name, "ai-agent-vm");

        state.adjust_vcpus(20);
        assert_eq!(state.config.vcpus, MAX_VCPU);
        state.adjust_vcpus(-50);
        assert_eq!(state.config.vcpus, MIN_VCPU);

        state.adjust_ram_mib(30000);
        assert_eq!(state.config.ram_mib, MAX_RAM_MIB);
        state.adjust_ram_mib(-30000);
        assert_eq!(state.config.ram_mib, MIN_RAM_MIB);

        state.active_field = MicroVmField::None;
        state.push_char_to_active_field("ignored");
        state.backspace_active_field();

        state.active_field = MicroVmField::KernelPath;
        state.push_char_to_active_field(".bak");
        assert!(state.config.kernel_path.ends_with(".bak"));
        state.backspace_active_field();
        assert!(state.config.kernel_path.ends_with(".ba"));

        state.active_field = MicroVmField::RootfsPath;
        state.push_char_to_active_field(".img");
        assert!(state.config.rootfs_path.ends_with(".img"));
        state.backspace_active_field();

        state.active_field = MicroVmField::AllowlistInput;
        state.push_char_to_active_field("example.org");
        assert_eq!(state.allowlist_input, "example.org");
        state.backspace_active_field();
        assert_eq!(state.allowlist_input, "example.or");

        state.active_field = MicroVmField::TestUrlInput;
        state.push_char_to_active_field("/v1");
        assert!(state.test_url_input.ends_with("/v1"));
        state.backspace_active_field();
    }

    #[test]
    fn manages_allowlist_and_evaluates_urls() {
        let mut state = MicroVmState::new();
        assert!(
            state
                .add_allowlist_entry("https://registry.npmjs.org/pkg")
                .is_ok()
        );
        assert!(
            state
                .custom_allowlist
                .contains(&"registry.npmjs.org".to_string())
        );
        // Duplicate rejected
        assert!(state.add_allowlist_entry("registry.npmjs.org").is_err());
        // Blank rejected
        assert!(state.add_allowlist_entry("   ").is_err());

        state.test_url_input = "https://registry.npmjs.org/react".to_string();
        let allowed = state.evaluate_test_url(true);
        assert!(allowed.allowed);

        // IMDS is still strictly denied even with custom allowlist
        state.test_url_input = "http://169.254.169.254/latest/meta-data/".to_string();
        let denied = state.evaluate_test_url(true);
        assert!(!denied.allowed);
        assert_eq!(denied.matched_rule, "deny-imds");

        let removed = state.remove_allowlist_entry(state.custom_allowlist.len() - 1);
        assert_eq!(removed.as_deref(), Some("registry.npmjs.org"));
        assert!(state.remove_allowlist_entry(999).is_none());
    }

    #[test]
    fn dry_run_live_spawn_stop_and_inspect_lifecycle() {
        let mut state = MicroVmState::new();
        let launched = state.launch_selected(true);
        assert!(launched.is_ok());
        assert_eq!(state.instances[0].status, MicroVmStatus::Running);
        assert_eq!(MicroVmStatus::Running.label(), "RUNNING");
        assert_eq!(MicroVmStatus::Stopped.label(), "STOPPED");
        assert_eq!(MicroVmStatus::Failed.label(), "FAILED");

        let report = state.inspect_selected();
        assert!(report.contains("cordon-vm-01"));
        assert!(report.contains("RUNNING"));

        let stopped = state.stop_selected();
        assert!(stopped.contains("Stopped MicroVM"));
        assert_eq!(state.instances[0].status, MicroVmStatus::Stopped);

        // Live spawn success with `/bin/true` and stop with real PID
        let live_ok = state.launch_selected_with_program("/bin/true", false);
        assert!(live_ok.is_ok());
        assert_eq!(state.instances[0].status, MicroVmStatus::Running);
        let stop_live = state.stop_selected();
        assert!(stop_live.contains("SIGTERM"));

        // Live spawn failure with nonexistent binary
        let live_err = state.launch_selected_with_program("nonexistent_vm_cli_xyz", false);
        assert!(live_err.is_err());
        assert_eq!(state.instances[0].status, MicroVmStatus::Failed);

        // Log cap + empty instance handling
        for i in 0..210 {
            state.push_log(format!("entry-{i}"));
        }
        assert_eq!(state.log_lines.len(), 200);
        state.instances.clear();
        assert_eq!(state.stop_selected(), "No MicroVM instance selected");
        assert_eq!(state.inspect_selected(), "No MicroVM selected.");
    }
}
