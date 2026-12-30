//! AppArmor discovery, verified transitions, and fail-closed launcher prefixes.

use std::io;
use std::process::{Output, Stdio};

use super::env::SANITIZED_LAUNCHER_PATH;
use crate::error::CordonError;

/// Name of the static launcher policy shipped in `deploy/apparmor`.
pub const AGENT_SHELL_APPARMOR_PROFILE: &str = "agent_shell";
const PROFILES_PATH: &str = "/sys/kernel/security/apparmor/profiles";

// Positional arguments, never shell interpolation, carry the profile and command.
// Recheck immediately before exec so a removed or complain-mode policy cannot
// silently turn a previously verified plan into an unconfined launch.
const ENFORCE_GUARD: &str = r#"IFS= read -r label < /proc/self/attr/current || [ -n "$label" ] || exit 125
if [ "$label" != "$1 (enforce)" ]; then
    printf '%s\n' 'Cordon: AppArmor enforce-mode attachment failed; refusing launch' >&2
    exit 125
fi
shift
exec "$@""#;

/// Returns the rendered kernel policy name for a Cordon profile slug.
#[must_use]
pub fn rendered_apparmor_profile_name(profile_name: &str) -> String {
    format!("cordon_{}", profile_name.replace('-', "_"))
}

/// Parses securityfs entries while preserving their enforcement mode.
#[must_use]
pub fn parse_loaded_apparmor_profiles(raw: &str) -> Vec<(String, String)> {
    raw.lines()
        .filter_map(|line| {
            let (name, rest) = line.split_once(" (")?;
            let mode = rest.split(')').next().unwrap_or_default().trim();
            Some((name.trim().to_owned(), mode.to_owned()))
        })
        .collect()
}

/// Reads loaded policies, preserving permission-denied and missing-file errors.
pub fn loaded_apparmor_profiles() -> io::Result<Vec<(String, String)>> {
    std::fs::read_to_string(PROFILES_PATH).map(|raw| parse_loaded_apparmor_profiles(&raw))
}

/// Reads kernel policy names without converting unreadable securityfs to absence.
pub fn loaded_apparmor_profile_names() -> io::Result<Vec<String>> {
    loaded_apparmor_profiles().map(|profiles| profiles.into_iter().map(|(name, _)| name).collect())
}

pub(super) fn kernel_apparmor_enabled() -> bool {
    match std::fs::read_to_string("/sys/module/apparmor/parameters/enabled") {
        Ok(value) => value.trim() != "N",
        // An unreadable parameter is not proof that the LSM is disabled.
        Err(_) => std::path::Path::new("/sys/module/apparmor").exists(),
    }
}

pub(super) fn trusted_aa_exec() -> Option<String> {
    std::env::split_paths(SANITIZED_LAUNCHER_PATH)
        .map(|dir| dir.join("aa-exec"))
        .find(|path| path.is_file())
        .map(|path| path.to_string_lossy().into_owned())
}

fn verify_probe_output(target: &str, output: &Output) -> Result<(), String> {
    let label = String::from_utf8_lossy(&output.stdout);
    if output.status.success() && label.trim() == format!("{target} (enforce)") {
        Ok(())
    } else {
        Err(format!(
            "profile '{target}' transition did not verify enforce mode (status={}, label={:?}, stderr={:?})",
            output.status,
            label.trim(),
            String::from_utf8_lossy(&output.stderr).trim()
        ))
    }
}

fn resolve_target(
    candidates: &[String],
    loaded: io::Result<Vec<(String, String)>>,
    enabled: bool,
    aa_exec: Option<&str>,
    mut probe: impl FnMut(&str, &str) -> Result<(), String>,
) -> Result<Option<String>, CordonError> {
    let (eligible, discovery_error) = match loaded {
        Ok(loaded) => (
            candidates
                .iter()
                .filter(|target| {
                    loaded
                        .iter()
                        .any(|(name, mode)| name == *target && mode == "enforce")
                })
                .cloned()
                .collect::<Vec<_>>(),
            None,
        ),
        Err(error) if error.kind() == io::ErrorKind::NotFound && !enabled => {
            return Ok(None);
        }
        Err(error) if error.kind() == io::ErrorKind::PermissionDenied => {
            // securityfs commonly requires root even when unprivileged transitions work.
            (
                candidates.to_vec(),
                Some(format!("{PROFILES_PATH}: {error}")),
            )
        }
        Err(error) => {
            return Err(CordonError::AppArmorUnavailable(format!(
                "cannot inspect AppArmor profiles at {PROFILES_PATH}: {error}; refusing degraded launch; run 'cordon doctor'"
            )));
        }
    };
    let Some(aa_exec) = aa_exec else {
        if !enabled && discovery_error.is_none() && eligible.is_empty() {
            return Ok(None);
        }
        return Err(CordonError::AppArmorUnavailable(
            "AppArmor verification requires aa-exec on the trusted launcher PATH; install apparmor utilities; refusing degraded launch".to_owned(),
        ));
    };
    let mut failures = Vec::new();
    for target in eligible {
        match probe(aa_exec, &target) {
            Ok(()) => return Ok(Some(target)),
            Err(error) => failures.push(error),
        }
    }
    if enabled || discovery_error.is_some() || !failures.is_empty() {
        return Err(CordonError::AppArmorUnavailable(format!(
            "AppArmor confinement could not be verified: {}; {}; refusing degraded launch; inspect policies with 'sudo aa-status' and load an enforce-mode Cordon policy",
            discovery_error.unwrap_or_else(|| "no attachable enforce-mode policy".to_owned()),
            failures.join("; ")
        )));
    }
    Ok(None)
}

#[cfg(feature = "test-support")]
fn test_apparmor_override() -> Option<Result<Option<String>, CordonError>> {
    match std::env::var("CORDON_APPARMOR_TEST_PROFILE") {
        Ok(value) if value == "none" => Some(Ok(None)),
        Ok(value) if !value.is_empty() => Some(Ok(Some(value))),
        _ => None,
    }
}

fn target_for(candidates: &[String]) -> Result<Option<String>, CordonError> {
    #[cfg(feature = "test-support")]
    if let Some(result) = test_apparmor_override() {
        return result;
    }
    resolve_target(
        candidates,
        loaded_apparmor_profiles(),
        kernel_apparmor_enabled(),
        trusted_aa_exec().as_deref(),
        |_, target| probe_sandbox_transition(target),
    )
}

/// Resolves an enforce-mode policy by a real, harmless kernel transition.
pub fn apparmor_confinement_target(profile_name: &str) -> Result<Option<String>, CordonError> {
    target_for(&[
        rendered_apparmor_profile_name(profile_name),
        AGENT_SHELL_APPARMOR_PROFILE.to_owned(),
    ])
}

fn confinement_prefix(target: Option<String>) -> Vec<String> {
    target.map_or_else(Vec::new, |target| {
        vec![
            "aa-exec".to_owned(),
            "-p".to_owned(),
            target.clone(),
            "--".to_owned(),
            "/bin/sh".to_owned(),
            "-c".to_owned(),
            ENFORCE_GUARD.to_owned(),
            "cordon-apparmor-guard".to_owned(),
            target,
        ]
    })
}

/// Builds a verified launcher prefix with a final enforce-mode check at spawn.
pub fn aa_exec_confinement_prefix(profile_name: &str) -> Result<Vec<String>, CordonError> {
    apparmor_confinement_target(profile_name).map(confinement_prefix)
}

/// MicroVM launchers must use their dedicated policy, never the native fallback.
pub fn aa_exec_microvm_confinement_prefix(profile_name: &str) -> Result<Vec<String>, CordonError> {
    target_for(&[format!(
        "{}_microvm",
        rendered_apparmor_profile_name(profile_name)
    )])
    .map(confinement_prefix)
}

fn is_cordon_guard(window: &[String]) -> bool {
    window.len() >= 9
        && window[0] == "aa-exec"
        && window[1] == "-p"
        && window[3] == "--"
        && window[4] == "/bin/sh"
        && window[5] == "-c"
        && window[6] == ENFORCE_GUARD
        && window[7] == "cordon-apparmor-guard"
        && window[2] == window[8]
}

/// Returns `true` only when the argv embeds Cordon's exact enforce-mode guard.
/// A workload argument that merely contains the word `aa-exec` does not qualify.
#[must_use]
pub fn argv_has_confinement(argv: &[String]) -> bool {
    argv.windows(9).any(is_cordon_guard)
}

/// Returns `true` only when the plan embeds Cordon's exact enforce-mode guard.
#[must_use]
pub fn plan_has_confinement(plan: &crate::domain::SandboxLaunchPlan) -> bool {
    argv_has_confinement(&plan.full_argv)
}

/// Removes only Cordon's exact trusted MAC wrapper when rewriting a VM payload.
/// A user command merely named aa-exec is not treated as a Cordon guard.
pub(crate) fn workload_after_confinement(payload: &[String]) -> &[String] {
    if is_cordon_guard(payload) {
        &payload[9..]
    } else {
        payload
    }
}

fn probe_sandbox_transition(target: &str) -> Result<(), String> {
    let aa_exec = trusted_aa_exec().ok_or("aa-exec missing on trusted launcher PATH")?;
    let mut args = vec![
        "--unshare-net",
        "--unshare-pid",
        "--unshare-ipc",
        "--ro-bind",
        "/",
        "/",
        "--dev",
        "/dev",
        "--proc",
        "/proc",
        "--cap-drop",
        "ALL",
        "--",
    ]
    .into_iter()
    .map(str::to_owned)
    .collect::<Vec<_>>();
    let mut prefix = confinement_prefix(Some(target.to_owned()));
    prefix[0] = aa_exec;
    args.extend(prefix);
    args.extend(["/bin/cat".to_owned(), "/proc/self/attr/current".to_owned()]);
    let output = super::env::sanitized_command("bwrap", &args)
        .stdin(Stdio::null())
        .output()
        .map_err(|error| format!("cannot probe isolated AppArmor launch: {error}"))?;
    verify_probe_output(target, &output)
}

pub(super) fn confinement_doctor_detail() -> (bool, String) {
    let discovery = match loaded_apparmor_profiles() {
        Ok(_) => "kernel profile list readable".to_owned(),
        Err(error) => format!("kernel profile list unavailable: {error}"),
    };
    match apparmor_confinement_target("ai-agent") {
        Ok(Some(target)) => (
            true,
            format!(
                "{discovery}; verified {target} (enforce) via aa-exec inside offline Bubblewrap with all capabilities dropped; mode rechecked before workload exec"
            ),
        ),
        Ok(None) => (
            false,
            format!("{discovery}; no attachable enforce-mode cordon_ai_agent/agent_shell policy"),
        ),
        Err(error) => (
            false,
            format!(
                "{discovery}; {error}; run 'cordon run --profile airgapped --offline -- /bin/true' to reproduce; inspect 'journalctl -k' for policy denials"
            ),
        ),
    }
}

#[cfg(test)]
#[path = "apparmor_tests.rs"]
mod tests;
