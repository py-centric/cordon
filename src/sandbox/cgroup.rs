//! cgroup v2 resource quota enforcement through `systemd-run --scope`.

use std::os::unix::fs::MetadataExt;

use crate::domain::{ResourceLimits, SandboxLaunchPlan};
use crate::error::CordonError;

/// Environment switch for explicitly accepting unenforced quotas on hosts without systemd.
pub const ALLOW_UNENFORCED_ENV: &str = "CORDON_ALLOW_UNENFORCED_QUOTAS";

fn is_root() -> bool {
    std::fs::metadata("/proc/self").is_ok_and(|metadata| metadata.uid() == 0)
}

/// Builds the `systemd-run --scope` property list for a resource budget.
#[must_use]
pub fn quota_properties(limits: ResourceLimits) -> Vec<String> {
    let mut properties = Vec::new();
    if limits.memory_mb > 0 {
        properties.push(format!("--property=MemoryMax={}M", limits.memory_mb));
        properties.push("--property=MemorySwapMax=0".to_owned());
    }
    if limits.cpu_quota_percent > 0 {
        properties.push(format!("--property=CPUQuota={}%", limits.cpu_quota_percent));
    }
    if limits.pids_max > 0 {
        properties.push(format!("--property=TasksMax={}", limits.pids_max));
    }
    properties
}

/// Wraps `argv` in a transient systemd scope carrying the cgroup quota properties.
#[must_use]
pub fn build_systemd_run_argv(
    systemd_run: &str,
    user_scope: bool,
    limits: ResourceLimits,
    argv: &[String],
) -> Vec<String> {
    let mut wrapped = vec![
        systemd_run.to_owned(),
        "--scope".to_owned(),
        "--collect".to_owned(),
        "--quiet".to_owned(),
    ];
    if user_scope {
        wrapped.push("--user".to_owned());
    }
    wrapped.extend(quota_properties(limits));
    wrapped.push("--".to_owned());
    wrapped.extend_from_slice(argv);
    wrapped
}

/// Applies cgroup v2 CPU, memory and PID quotas to a prepared live launch.
///
/// Quotas fail closed when `systemd-run` is unavailable. Set
/// `CORDON_ALLOW_UNENFORCED_QUOTAS=1` only on a deliberately degraded host.
pub fn enforce_resource_limits(
    plan: &SandboxLaunchPlan,
    argv: Vec<String>,
) -> Result<(Vec<String>, Option<String>), CordonError> {
    let allow_unenforced = std::env::var(ALLOW_UNENFORCED_ENV).is_ok_and(|value| value == "1");
    let systemd_run = super::policy::find_binary_on_path("systemd-run");
    enforce_with(plan, argv, systemd_run.as_deref(), allow_unenforced)
}

fn enforce_with(
    plan: &SandboxLaunchPlan,
    argv: Vec<String>,
    systemd_run: Option<&str>,
    allow_unenforced: bool,
) -> Result<(Vec<String>, Option<String>), CordonError> {
    let limits = plan.resource_limits;
    if limits.is_unlimited() || argv.is_empty() {
        return Ok((argv, None));
    }
    let Some(systemd_run) = systemd_run else {
        if allow_unenforced {
            return Ok((
                argv,
                Some(format!(
                    "systemd-run unavailable; cgroup quotas are NOT enforced ({ALLOW_UNENFORCED_ENV}=1)"
                )),
            ));
        }
        return Err(CordonError::InvalidInput(format!(
            "resource quotas require systemd-run for cgroup v2 enforcement; install systemd or set {ALLOW_UNENFORCED_ENV}=1 to explicitly accept unenforced quotas"
        )));
    };
    let wrapped = build_systemd_run_argv(systemd_run, !is_root(), limits, &argv);
    Ok((
        wrapped,
        Some(format!(
            "cgroup v2 quotas: memory={}MiB cpu={}% pids={}",
            limits.memory_mb, limits.cpu_quota_percent, limits.pids_max
        )),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn limits() -> ResourceLimits {
        ResourceLimits {
            memory_mb: 1024,
            cpu_quota_percent: 150,
            pids_max: 256,
            tmpfs_mb: 128,
        }
    }

    #[test]
    fn quota_properties_cover_memory_cpu_and_pids() {
        let properties = quota_properties(limits());
        assert!(properties.iter().any(|p| p == "--property=MemoryMax=1024M"));
        assert!(properties.iter().any(|p| p == "--property=CPUQuota=150%"));
        assert!(properties.iter().any(|p| p == "--property=TasksMax=256"));
        assert_eq!(
            quota_properties(ResourceLimits::default()),
            Vec::<String>::new()
        );
    }

    #[test]
    fn systemd_run_argv_preserves_command_and_user_scope() {
        let argv = vec!["bwrap".to_owned(), "--version".to_owned()];
        let wrapped = build_systemd_run_argv("/usr/bin/systemd-run", true, limits(), &argv);
        assert_eq!(wrapped[0], "/usr/bin/systemd-run");
        assert!(wrapped.contains(&"--user".to_owned()));
        assert!(wrapped.contains(&"--property=MemoryMax=1024M".to_owned()));
        assert_eq!(&wrapped[wrapped.len() - 2..], &argv[..]);
        let system = build_systemd_run_argv("/usr/bin/systemd-run", false, limits(), &argv);
        assert!(!system.contains(&"--user".to_owned()));
    }

    #[test]
    fn missing_systemd_run_fails_closed_unless_explicitly_allowed() {
        let profile =
            crate::profiles::get_profile("ai-agent").unwrap_or_else(|e| panic!("profile: {e}"));
        let plan = crate::sandbox::compile_launch_plan(
            &profile,
            std::path::Path::new("."),
            &["true".to_owned()],
            &[],
            &[],
        )
        .unwrap_or_else(|e| panic!("plan: {e}"));
        let argv = vec!["bwrap".to_owned()];
        assert!(enforce_with(&plan, argv.clone(), None, false).is_err());
        let (returned, notice) =
            enforce_with(&plan, argv.clone(), None, true).unwrap_or_else(|e| panic!("allow: {e}"));
        assert_eq!(returned, argv);
        assert!(notice.is_some_and(|value| value.contains("NOT enforced")));
    }

    #[test]
    fn unlimited_limits_leave_argv_untouched() {
        let profile =
            crate::profiles::get_profile("ai-agent").unwrap_or_else(|e| panic!("profile: {e}"));
        let mut plan = crate::sandbox::compile_launch_plan(
            &profile,
            std::path::Path::new("."),
            &["true".to_owned()],
            &[],
            &[],
        )
        .unwrap_or_else(|e| panic!("plan: {e}"));
        plan.resource_limits = ResourceLimits::default();
        let (wrapped, notice) = enforce_resource_limits(&plan, vec!["bwrap".to_owned()])
            .unwrap_or_else(|e| panic!("enforce: {e}"));
        assert_eq!(wrapped, vec!["bwrap".to_owned()]);
        assert!(notice.is_none());
    }
}
