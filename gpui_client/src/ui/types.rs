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
    /// Job inventory filter.
    JobSearch,
    /// Audit event filter.
    EventSearch,
    /// Log filter.
    LogSearch,
    /// Cordonfile builder entry input.
    BuilderInput,
    /// Session-only control-plane URL.
    ConnectionUrl,
    /// Session-only bearer credential.
    ConnectionToken,
    /// Snapshot output name, separate from restore configuration.
    SnapshotName,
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

    /// True for read-only list filters.
    pub const fn is_filter(self) -> bool {
        matches!(self, Self::JobSearch | Self::EventSearch | Self::LogSearch)
    }

    /// True for the Cordonfile builder input.
    pub const fn is_builder(self) -> bool {
        matches!(self, Self::BuilderInput)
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
            Self::JobSearch => "field.search",
            Self::EventSearch => "field.search",
            Self::LogSearch => "field.search",
            Self::BuilderInput => "builder.value",
            Self::ConnectionUrl => "connection.base",
            Self::ConnectionToken => "connection.token",
            Self::SnapshotName => "field.vm_snapshot",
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
    /// Global job inventory.
    Jobs,
    /// Rendered AppArmor and network policy.
    Policy,
    /// Service metadata and licence.
    About,
    /// Structured Cordonfile builder.
    Builder,
    /// Persisted workbench customization.
    Settings,
}

impl PanelTab {
    /// The four screens shared with the web operator console.
    pub const OPERATOR_CONSOLE: [Self; 4] =
        [Self::Simulator, Self::Profiles, Self::Plan, Self::Events];

    /// All tabs, with the operator console screens exposed first.
    pub const ALL: [Self; 18] = [
        Self::Simulator,
        Self::Profiles,
        Self::Plan,
        Self::Events,
        Self::Status,
        Self::Logs,
        Self::Doctor,
        Self::Snapshots,
        Self::Images,
        Self::Metrics,
        Self::Templates,
        Self::Gates,
        Self::Connection,
        Self::Jobs,
        Self::Policy,
        Self::About,
        Self::Builder,
        Self::Settings,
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
            Self::Jobs => "nav.jobs",
            Self::Policy => "nav.policy",
            Self::About => "nav.about",
            Self::Builder => "nav.builder",
            Self::Settings => "nav.settings",
        }
    }
}

/// Rendered policy view.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PolicyView {
    /// AppArmor profile text.
    AppArmor,
    /// Network namespace and firewall commands.
    Network,
}

impl PolicyView {
    /// All policy views.
    pub const ALL: [Self; 2] = [Self::AppArmor, Self::Network];

    /// Translation key.
    pub const fn key(self) -> &'static str {
        match self {
            Self::AppArmor => "policy.apparmor",
            Self::Network => "policy.network",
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
    /// Restore to the exact target confirmed by the operator.
    RestoreTarget {
        sandbox_id: String,
        snapshot: String,
    },
    /// Stop the captured sandbox.
    StopSandbox(String),
    /// Confirm a bulk action against a captured list.
    Bulk { ids: Vec<String>, delete: bool },
}

impl ConfirmAction {
    /// Confirmation prompt.
    pub fn prompt(&self, locale: Locale) -> String {
        match self {
            Self::DeleteSandbox(id) => tr(locale, "confirm.delete_sandbox").replace("{}", id),
            Self::DeleteSnapshot(name) => tr(locale, "confirm.delete_snapshot").replace("{}", name),
            Self::DiscardAndSelect(id) => tr(locale, "confirm.discard_select").replace("{}", id),
            Self::DiscardAndNew => tr(locale, "confirm.discard_new").to_owned(),
            Self::RestoreTarget {
                sandbox_id,
                snapshot,
            } => format!(
                "{}: {sandbox_id}",
                tr(locale, "confirm.restore_snapshot").replace("{}", snapshot)
            ),
            Self::StopSandbox(id) => format!("{}: {id}", tr(locale, "toolbar.stop")),
            Self::Bulk { ids, delete } => format!(
                "{}: {}",
                tr(
                    locale,
                    if *delete {
                        "toolbar.delete"
                    } else {
                        "toolbar.stop"
                    }
                ),
                ids.join(", ")
            ),
        }
    }
}

#[cfg(test)]
#[path = "types_tests.rs"]
mod tests;
