//! Workbench field, tab, and confirmation types.

use crate::i18n::{Locale, tr};

/// Editable form field.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Field {
    /// Sandbox list search.
    Search,
    /// Sandbox name.
    Name,
    /// Workload profile.
    Profile,
    /// Workspace path.
    Workspace,
    /// Command line.
    Command,
    /// Memory limit.
    Memory,
    /// CPU quota.
    Cpu,
    /// PID limit.
    Pids,
    /// Cordonfile content.
    Config,
    /// Config format.
    ConfigFormat,
    /// MicroVM backend.
    VmBackend,
    /// MicroVM vCPUs.
    VmCpus,
    /// MicroVM memory.
    VmMemory,
    /// MicroVM disk mode.
    VmDisk,
    /// Kernel image.
    VmKernel,
    /// Rootfs image.
    VmRootfs,
    /// Snapshot name.
    VmSnapshot,
    /// Disk IOPS.
    VmDiskIops,
    /// Disk bandwidth.
    VmDiskMib,
    /// Network bandwidth.
    VmNetMbit,
    /// Simulator profile.
    SimProfile,
    /// Simulator URL.
    SimUrl,
    /// Simulator method.
    SimMethod,
    /// Simulator body.
    SimBody,
}

impl Field {
    /// All fields in display order.
    pub const ALL: [Self; 19] = [
        Self::Name,
        Self::Profile,
        Self::Workspace,
        Self::Command,
        Self::Memory,
        Self::Cpu,
        Self::Pids,
        Self::Config,
        Self::ConfigFormat,
        Self::VmBackend,
        Self::VmCpus,
        Self::VmMemory,
        Self::VmDisk,
        Self::VmKernel,
        Self::VmRootfs,
        Self::VmSnapshot,
        Self::VmDiskIops,
        Self::VmDiskMib,
        Self::VmNetMbit,
    ];

    /// Simulator fields in Tab order.
    pub const SIM_ALL: [Self; 4] = [
        Self::SimProfile,
        Self::SimUrl,
        Self::SimMethod,
        Self::SimBody,
    ];

    /// True for the L7 simulator editors.
    pub const fn is_simulator(self) -> bool {
        matches!(
            self,
            Self::SimProfile | Self::SimUrl | Self::SimMethod | Self::SimBody
        )
    }

    /// Translation key for the field label.
    pub const fn label_key(self) -> &'static str {
        match self {
            Self::Search => "field.search",
            Self::Name => "field.name",
            Self::Profile => "field.profile",
            Self::Workspace => "field.workspace",
            Self::Command => "field.command",
            Self::Memory => "field.memory",
            Self::Cpu => "field.cpu",
            Self::Pids => "field.pids",
            Self::Config => "field.config",
            Self::ConfigFormat => "field.config_format",
            Self::VmBackend => "field.vm_backend",
            Self::VmCpus => "field.vm_cpus",
            Self::VmMemory => "field.vm_memory",
            Self::VmDisk => "field.vm_disk",
            Self::VmKernel => "field.vm_kernel",
            Self::VmRootfs => "field.vm_rootfs",
            Self::VmSnapshot => "field.vm_snapshot",
            Self::VmDiskIops => "field.vm_disk_iops",
            Self::VmDiskMib => "field.vm_disk_mib",
            Self::VmNetMbit => "field.vm_net_mbit",
            Self::SimProfile => "field.profile",
            Self::SimUrl => "field.sim_url",
            Self::SimMethod => "field.sim_method",
            Self::SimBody => "field.sim_body",
        }
    }

    /// True for the multiline Cordonfile editor.
    pub const fn multiline(self) -> bool {
        matches!(self, Self::Config | Self::SimBody)
    }

    /// True for MicroVM-only fields.
    pub const fn is_microvm(self) -> bool {
        matches!(
            self,
            Self::VmBackend
                | Self::VmCpus
                | Self::VmMemory
                | Self::VmDisk
                | Self::VmKernel
                | Self::VmRootfs
                | Self::VmSnapshot
                | Self::VmDiskIops
                | Self::VmDiskMib
                | Self::VmNetMbit
        )
    }
}

/// Right-hand monitoring tab.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PanelTab {
    /// Launch plan.
    Plan,
    /// Job status.
    Status,
    /// Job logs.
    Logs,
    /// Doctor checks.
    Doctor,
    /// Audit events.
    Events,
    /// Named snapshots.
    Snapshots,
    /// Kernel and rootfs images.
    Images,
    /// Metrics.
    Metrics,
    /// Reproducible templates.
    Templates,
    /// Five-gate explainer.
    Gates,
    /// L7 policy simulator.
    Simulator,
    /// Profile catalog.
    Profiles,
    /// Connection and diagnostics.
    Connection,
}

impl PanelTab {
    /// All tabs.
    pub const ALL: [Self; 13] = [
        Self::Plan,
        Self::Status,
        Self::Logs,
        Self::Doctor,
        Self::Events,
        Self::Snapshots,
        Self::Images,
        Self::Metrics,
        Self::Templates,
        Self::Gates,
        Self::Simulator,
        Self::Profiles,
        Self::Connection,
    ];

    /// Translation key.
    pub const fn key(self) -> &'static str {
        match self {
            Self::Plan => "nav.plan",
            Self::Status => "nav.status",
            Self::Logs => "nav.logs",
            Self::Doctor => "nav.doctor",
            Self::Events => "nav.events",
            Self::Snapshots => "nav.snapshots",
            Self::Images => "nav.images",
            Self::Metrics => "nav.metrics",
            Self::Templates => "nav.templates",
            Self::Gates => "nav.gates",
            Self::Simulator => "nav.simulator",
            Self::Profiles => "nav.profiles",
            Self::Connection => "nav.connection",
        }
    }
}

/// L7 simulator presets.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SimulatorPreset {
    /// Allowed LLM POST.
    AllowLlm,
    /// Blocked DoH bypass.
    BlockDoh,
    /// Blocked PyPI POST.
    BlockPyPi,
    /// Blocked secret leak.
    BlockSecret,
}

impl SimulatorPreset {
    /// Preset label key.
    pub const fn label_key(self) -> &'static str {
        match self {
            Self::AllowLlm => "sim.preset_allow_llm",
            Self::BlockDoh => "sim.preset_block_doh",
            Self::BlockPyPi => "sim.preset_block_pypi",
            Self::BlockSecret => "sim.preset_block_secret",
        }
    }

    /// URL, method, and body for the preset.
    pub const fn values(self) -> (&'static str, &'static str, &'static str) {
        match self {
            Self::AllowLlm => ("https://api.openai.com/v1/chat/completions", "POST", ""),
            Self::BlockDoh => ("https://1.1.1.1/dns-query", "GET", ""),
            Self::BlockPyPi => ("https://pypi.org/legacy/", "POST", ""),
            Self::BlockSecret => (
                "https://api.openai.com/v1/chat/completions",
                "POST",
                "Authorization: Bearer sk-proj-abcdefghijklmnopqrstuvwxyz",
            ),
        }
    }
}

/// Pending destructive action awaiting confirmation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConfirmAction {
    /// Delete a sandbox.
    DeleteSandbox(String),
    /// Delete a snapshot.
    DeleteSnapshot(String),
    /// Discard edits and select a sandbox.
    DiscardAndSelect(String),
    /// Discard edits and start a new form.
    DiscardAndNew,
}

impl ConfirmAction {
    /// Confirmation prompt.
    pub fn prompt(&self, locale: Locale) -> String {
        match self {
            Self::DeleteSandbox(id) => tr(locale, "confirm.delete_sandbox").replace("{}", id),
            Self::DeleteSnapshot(name) => tr(locale, "confirm.delete_snapshot").replace("{}", name),
            Self::DiscardAndSelect(id) => tr(locale, "confirm.discard_select").replace("{}", id),
            Self::DiscardAndNew => tr(locale, "confirm.discard_new").to_owned(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn simulator_fields_are_disjoint_from_sandbox_fields() {
        for field in Field::SIM_ALL {
            assert!(field.is_simulator());
            assert!(!Field::ALL.contains(&field));
            assert!(!field.label_key().is_empty());
            assert!(field.label_key().starts_with("field."));
        }
        for field in Field::ALL {
            assert!(!field.is_simulator());
            assert!(field.label_key().starts_with("field."));
        }
    }

    #[test]
    fn field_flags_and_tab_keys_are_complete() {
        assert!(Field::Config.multiline());
        assert!(Field::SimBody.multiline());
        assert!(!Field::Name.multiline());
        for field in [
            Field::VmBackend,
            Field::VmCpus,
            Field::VmMemory,
            Field::VmDisk,
            Field::VmKernel,
            Field::VmRootfs,
            Field::VmSnapshot,
            Field::VmDiskIops,
            Field::VmDiskMib,
            Field::VmNetMbit,
        ] {
            assert!(field.is_microvm());
        }
        assert!(!Field::Name.is_microvm());
        for tab in PanelTab::ALL {
            assert!(tab.key().starts_with("nav."));
        }
    }

    #[test]
    fn simulator_presets_are_well_formed() {
        for preset in [
            SimulatorPreset::AllowLlm,
            SimulatorPreset::BlockDoh,
            SimulatorPreset::BlockPyPi,
            SimulatorPreset::BlockSecret,
        ] {
            let (url, method, body) = preset.values();
            assert!(url.starts_with("https://"));
            assert!(!method.is_empty());
            assert_eq!(method, method.to_uppercase());
            assert!(preset.label_key().starts_with("sim.preset_"));
            if preset == SimulatorPreset::BlockSecret {
                assert!(body.contains("Authorization: Bearer "));
            }
        }
    }

    #[test]
    fn confirmation_prompts_substitute_the_target() {
        let prompt = ConfirmAction::DeleteSandbox("sandbox-1".to_owned()).prompt(Locale::En);
        assert!(prompt.contains("sandbox-1"));
        assert!(!prompt.contains("{}"));
        let prompt = ConfirmAction::DiscardAndNew.prompt(Locale::Af);
        assert!(!prompt.is_empty());
    }
}
