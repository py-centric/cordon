//! Workbench field, tab, and confirmation types.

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

    /// Human label.
    pub const fn label(self) -> &'static str {
        match self {
            Self::Search => "Search",
            Self::Name => "Name",
            Self::Profile => "Profile",
            Self::Workspace => "Workspace",
            Self::Command => "Command",
            Self::Memory => "Memory MiB",
            Self::Cpu => "CPU quota %",
            Self::Pids => "PIDs max",
            Self::Config => "Cordonfile",
            Self::ConfigFormat => "Config format",
            Self::VmBackend => "MicroVM backend",
            Self::VmCpus => "MicroVM vCPUs",
            Self::VmMemory => "MicroVM MiB",
            Self::VmDisk => "MicroVM disk mode",
            Self::VmKernel => "Kernel image",
            Self::VmRootfs => "Rootfs image",
            Self::VmSnapshot => "Snapshot",
            Self::VmDiskIops => "Disk IOPS",
            Self::VmDiskMib => "Disk MiB/s",
            Self::VmNetMbit => "Net Mbit/s",
        }
    }

    /// True for the multiline Cordonfile editor.
    pub const fn multiline(self) -> bool {
        matches!(self, Self::Config)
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
}

impl PanelTab {
    /// All tabs.
    pub const ALL: [Self; 9] = [
        Self::Plan,
        Self::Status,
        Self::Logs,
        Self::Doctor,
        Self::Events,
        Self::Snapshots,
        Self::Images,
        Self::Metrics,
        Self::Templates,
    ];

    /// Tab label.
    pub const fn label(self) -> &'static str {
        match self {
            Self::Plan => "Plan",
            Self::Status => "Status",
            Self::Logs => "Logs",
            Self::Doctor => "Doctor",
            Self::Events => "Events",
            Self::Snapshots => "Snapshots",
            Self::Images => "Images",
            Self::Metrics => "Metrics",
            Self::Templates => "Templates",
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
    pub fn prompt(&self) -> String {
        match self {
            Self::DeleteSandbox(id) => format!("Delete sandbox '{id}'? This cannot be undone."),
            Self::DeleteSnapshot(name) => format!("Delete snapshot '{name}'?"),
            Self::DiscardAndSelect(id) => format!("Discard unsaved changes and select '{id}'?"),
            Self::DiscardAndNew => "Discard unsaved changes and start a new sandbox?".to_owned(),
        }
    }
}

