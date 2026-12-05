//! Small locale table for the workbench.
//!
//! English is the complete table. Afrikaans and Zulu override shared surfaces
//! and fall back to English for GPUI-only operational labels.

/// Interface locale.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Locale {
    /// English.
    En,
    /// Afrikaans.
    Af,
    /// isiZulu.
    Zu,
}

impl Locale {
    /// Cycles to the next locale.
    #[must_use]
    pub const fn next(self) -> Self {
        match self {
            Self::En => Self::Af,
            Self::Af => Self::Zu,
            Self::Zu => Self::En,
        }
    }

    /// Uppercase locale code for the toggle.
    #[must_use]
    pub const fn code(self) -> &'static str {
        match self {
            Self::En => "EN",
            Self::Af => "AF",
            Self::Zu => "ZU",
        }
    }
}

const EN: &[(&str, &str)] = &[
    ("field.search", "Search"),
    ("field.name", "Name"),
    ("field.profile", "Profile"),
    ("field.workspace", "Workspace"),
    ("field.command", "Command"),
    ("field.memory", "Memory MiB"),
    ("field.cpu", "CPU quota %"),
    ("field.pids", "PIDs max"),
    ("field.config", "Cordonfile"),
    ("field.config_format", "Config format"),
    ("field.vm_backend", "MicroVM backend"),
    ("field.vm_cpus", "MicroVM vCPUs"),
    ("field.vm_memory", "MicroVM MiB"),
    ("field.vm_disk", "MicroVM disk mode"),
    ("field.vm_kernel", "Kernel image"),
    ("field.vm_rootfs", "Rootfs image"),
    ("field.vm_snapshot", "Snapshot"),
    ("field.vm_disk_iops", "Disk IOPS"),
    ("field.vm_disk_mib", "Disk MiB/s"),
    ("field.vm_net_mbit", "Net Mbit/s"),
    ("field.sim_url", "Target URL"),
    ("field.sim_method", "HTTP Method"),
    ("field.sim_body", "Request Body"),
    ("app.title", "Cordon Sandbox Workbench"),
    (
        "app.subtitle",
        "5-Gate Kernel Sandbox & L3-L7 Network Inspection",
    ),
    ("nav.profiles", "Profiles"),
    ("nav.connection", "Connection"),
    ("nav.plan", "Plan"),
    ("nav.status", "Status"),
    ("nav.logs", "Logs"),
    ("nav.doctor", "Doctor"),
    ("nav.events", "Audit Stream"),
    ("nav.snapshots", "Snapshots"),
    ("nav.images", "Images"),
    ("nav.metrics", "Metrics"),
    ("nav.templates", "Templates"),
    ("nav.gates", "5-Gate Rail"),
    ("nav.simulator", "L7 Simulator"),
    ("toolbar.refresh", "Refresh"),
    ("toolbar.new", "New"),
    ("toolbar.create", "Create"),
    ("toolbar.save", "Save"),
    ("toolbar.delete", "Delete"),
    ("toolbar.compile", "Compile"),
    ("toolbar.run", "Run"),
    ("toolbar.stop", "Stop"),
    ("toolbar.snapshot", "Snapshot"),
    ("toolbar.doctor", "Doctor"),
    ("toolbar.events", "Events"),
    ("toolbar.restore", "Restore"),
    ("toolbar.use", "Use"),
    ("toolbar.retry", "Retry"),
    ("toolbar.theme", "Theme"),
    ("toolbar.locale", "Language"),
    ("status.unsaved", "unsaved changes"),
    ("status.saved", "saved"),
    ("status.synced", "synced {}s ago"),
    ("status.connecting", "Connecting to the control plane..."),
    ("status.select_save", "Select a sandbox before saving."),
    ("status.select_run", "Select a sandbox before running."),
    ("status.select_delete", "Select a sandbox before deleting."),
    (
        "status.select_compile",
        "Select a sandbox before compiling.",
    ),
    ("status.select_stop", "Select a sandbox before stopping."),
    (
        "status.select_snapshot",
        "Select a sandbox before creating a snapshot.",
    ),
    (
        "status.snapshot_name_required",
        "Enter a snapshot name in the MicroVM form.",
    ),
    ("status.save_before_run", "Save changes before running."),
    ("status.sandbox_missing", "Sandbox '{}' no longer exists."),
    ("status.busy", "syncing..."),
    ("status.refreshing", "refreshing..."),
    (
        "status.refresh_in_progress",
        "A refresh is already in progress.",
    ),
    (
        "status.operation_in_progress",
        "An operation is already in progress.",
    ),
    ("status.ready", "Ready."),
    ("status.evaluated", "L7 flow evaluated."),
    ("status.created", "Created '{}'."),
    ("status.saved_sandbox", "Saved '{}'."),
    ("status.started", "Started job {}."),
    ("status.stop_requested", "Stop requested."),
    ("status.snapshot_started", "Snapshot job {} started."),
    ("status.deleted", "Sandbox deleted."),
    ("status.snapshot_deleted", "Snapshot deleted."),
    ("status.selected", "Selected '{}'."),
    ("status.new_form", "New sandbox form."),
    ("status.refreshed", "Control plane refreshed."),
    ("status.doctor", "Doctor report refreshed."),
    ("status.events", "Audit events refreshed."),
    ("status.template", "Applied template '{}'."),
    ("status.compiled", "Launch plan compiled."),
    ("status.profile_required", "Profile is required."),
    ("status.url_required", "Target URL is required."),
    ("confirm.title", "Confirm action"),
    ("confirm.cancel", "Cancel"),
    ("confirm.confirm", "Confirm"),
    (
        "confirm.delete_sandbox",
        "Delete sandbox '{}'? This cannot be undone.",
    ),
    ("confirm.delete_snapshot", "Delete snapshot '{}'?"),
    (
        "confirm.discard_select",
        "Discard unsaved changes and select '{}'?",
    ),
    (
        "confirm.discard_new",
        "Discard unsaved changes and start a new sandbox?",
    ),
    ("list.title", "Sandboxes"),
    ("list.search", "Filter by name, profile, or id"),
    ("form.title", "Configuration"),
    ("form.general", "General"),
    ("form.quotas", "Resource quotas"),
    ("form.cordonfile", "Cordonfile"),
    ("form.microvm", "MicroVM"),
    (
        "form.qemu_unqualified",
        "QEMU MicroVM is experimental in this release; qualify it on your host before relying on it.",
    ),
    ("form.enable_microvm", "Enable MicroVM"),
    ("form.disable_microvm", "Disable MicroVM"),
    ("form.clear", "Clear"),
    ("form.empty", "(empty)"),
    ("monitor.title", "Monitor"),
    ("connection.title", "Connection & Diagnostics"),
    ("connection.base", "API base"),
    ("connection.auth", "Authentication"),
    ("connection.auth_token", "Bearer token"),
    ("connection.auth_none", "No token"),
    ("connection.version", "Server version"),
    ("connection.health", "Health"),
    ("connection.readiness", "Readiness"),
    ("connection.last_refresh", "Last refresh"),
    ("connection.failures", "Poll failures"),
    ("connection.test", "Test connection"),
    ("connection.copy", "Copy diagnostics"),
    ("connection.copied", "Diagnostics copied to the clipboard."),
    ("connection.unknown", "unknown"),
    (
        "empty.plan",
        "Compile a sandbox to inspect its launch plan.",
    ),
    ("empty.job", "No job has run for this sandbox."),
    ("empty.logs", "No log lines for the selected sandbox."),
    ("empty.doctor", "Run Doctor to inspect host gates."),
    ("empty.events", "No audit events loaded."),
    ("empty.snapshots", "No named snapshots found."),
    (
        "empty.images",
        "No kernel or rootfs images found in allowlisted roots.",
    ),
    ("empty.templates", "No reproducible templates loaded."),
    ("health.online", "API {}"),
    ("health.readiness", "readiness"),
    ("health.jobs", "{} job(s)"),
    ("theme.light", "Light"),
    ("theme.dark", "Dark"),
    ("theme.high_contrast", "High Contrast (7:1)"),
    ("gates.title", "5-Gate Rail"),
    ("gates.gate1.title", "Gate 1: Network Namespace & iptables"),
    (
        "gates.gate1.body",
        "Dedicated ip netns + veth enforcement: agent-net 10.200.1.0/24 with route_localnet=0, TCP 80/443 REDIRECT to :8080, DNS redirected to 10.200.1.1:53, UDP 443 QUIC REJECT, and fail-closed FORWARD DROP.",
    ),
    ("gates.gate2.title", "Gate 2: AppArmor 4.0 MAC"),
    (
        "gates.gate2.body",
        "Mandatory Access Control (abi <abi/4.0>) denying capability sys_admin, net_admin, and sys_ptrace, blocking /tmp execution, and protecting ~/.ssh, ~/.aws, and ~/.gnupg.",
    ),
    ("gates.gate3.title", "Gate 3: Bubblewrap VFS"),
    (
        "gates.gate3.body",
        "Unprivileged mount, pid, and ipc namespaces (--ro-bind / /) masking 20 destructive binaries with /dev/null, refusing / or HOME read-write mounts, and binding .git read-only (EC-01).",
    ),
    ("gates.gate4.title", "Gate 4: Layer 7 mitmproxy"),
    (
        "gates.gate4.body",
        "Default-deny domain allowlist, DoH block, FR-5.4 mutating HTTP verb guard (POST blocked on package registries), and 9-pattern secret exfiltration scanner.",
    ),
    ("gates.gate5.title", "Gate 5: tshark PCAP Ring Buffer"),
    (
        "gates.gate5.body",
        "Bounded 1 GB rotating L3/L4 packet capture paired with structured JSONL audit logs and Prometheus telemetry.",
    ),
    ("sim.title", "L7 Policy Simulator"),
    ("sim.profile", "Profile"),
    ("sim.url", "Target URL"),
    ("sim.method", "HTTP Method"),
    ("sim.body", "Request Body (optional)"),
    ("sim.evaluate", "Evaluate L7 Flow"),
    ("sim.preset_allow_llm", "Preset: Allowed LLM POST"),
    ("sim.preset_block_doh", "Preset: Block DoH Bypass"),
    ("sim.preset_block_pypi", "Preset: Block PyPI POST"),
    ("sim.preset_block_secret", "Preset: Block Secret Leak"),
    (
        "sim.empty",
        "Evaluate a flow to see the live policy verdict.",
    ),
    ("sim.verdict", "Verdict"),
    ("sim.status_code", "HTTP status"),
    ("sim.reason", "Reason"),
    ("sim.rule", "Matched rule"),
    ("sim.latency", "Latency (us)"),
    ("config.preview", "Preview Launch Plan"),
    (
        "config.empty",
        "Paste a Cordonfile, Cordonfile.toml, or cordon.json, then preview its deterministic 5-gate launch plan.",
    ),
    ("config.title", "Config Preview"),
    ("config.plan", "Launch plan"),
    (
        "config.invalid_url",
        "Target URL must start with http:// or https://",
    ),
    (
        "footer.attribution",
        "Developed by PyCentric | Cordon Layer 0 Security Engine | Source: https://github.com/pycentric/cordon",
    ),
    ("error.title", "Request failed"),
    ("error.retry", "Retry"),
];

use crate::i18n_locales::{AF, ZU};

/// Translates a key, falling back to English and then the key itself.
#[must_use]
pub fn tr(locale: Locale, key: &'static str) -> &'static str {
    let table = match locale {
        Locale::En => EN,
        Locale::Af => AF,
        Locale::Zu => ZU,
    };
    lookup(table, key)
        .or_else(|| lookup(EN, key))
        .unwrap_or(key)
}

fn lookup(table: &'static [(&'static str, &'static str)], key: &str) -> Option<&'static str> {
    table
        .iter()
        .find(|(candidate, _)| *candidate == key)
        .map(|(_, value)| *value)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn overlays_have_no_unknown_keys_and_every_key_resolves() {
        for (key, _) in AF.iter().chain(ZU.iter()) {
            assert!(lookup(EN, key).is_some(), "unknown overlay key: {key}");
        }
        for (key, value) in EN {
            assert!(!value.is_empty(), "empty English value for {key}");
            for locale in [Locale::En, Locale::Af, Locale::Zu] {
                assert!(!tr(locale, key).is_empty(), "missing {key} for {locale:?}");
            }
        }
    }

    #[test]
    fn locales_cycle_and_known_keys_translate() {
        assert_eq!(Locale::En.next(), Locale::Af);
        assert_eq!(Locale::Af.next(), Locale::Zu);
        assert_eq!(Locale::Zu.next(), Locale::En);
        assert_eq!(Locale::En.code(), "EN");
        assert_eq!(tr(Locale::En, "nav.gates"), "5-Gate Rail");
        assert_eq!(tr(Locale::Af, "nav.gates"), "5-Hek Argitektuur");
        assert_eq!(tr(Locale::Zu, "nav.gates"), "Umgudu Wamasango Ayi-5");
        assert_eq!(tr(Locale::Af, "toolbar.run"), "Hardloop");
        assert_eq!(tr(Locale::Af, "missing.key"), "missing.key");
    }
}
