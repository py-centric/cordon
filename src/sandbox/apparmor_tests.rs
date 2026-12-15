//! Deterministic AppArmor detection regressions; no privileged policy loading.

use std::os::unix::process::ExitStatusExt;
use std::process::Command;

use super::*;

fn candidates() -> Vec<String> {
    vec!["cordon_ai_agent".to_owned(), "agent_shell".to_owned()]
}

fn denied() -> io::Result<Vec<(String, String)>> {
    Err(io::Error::from(io::ErrorKind::PermissionDenied))
}

#[test]
fn unreadable_list_uses_verified_transition_not_empty_list() -> anyhow::Result<()> {
    let mut probed = Vec::new();
    let target = resolve_target(
        &candidates(),
        denied(),
        true,
        Some("/usr/bin/aa-exec"),
        |_, target| {
            probed.push(target.to_owned());
            if target == "agent_shell" {
                Ok(())
            } else {
                Err("not loaded".to_owned())
            }
        },
    )?;
    assert_eq!(target.as_deref(), Some("agent_shell"));
    assert_eq!(probed, candidates());
    Ok(())
}

#[test]
fn denied_list_and_failed_probes_refuse_degraded_plan() {
    let result = resolve_target(&candidates(), denied(), true, Some("aa-exec"), |_, _| {
        Err("profile missing or not enforced".to_owned())
    });
    let Err(error) = result else {
        panic!("unverified policies must not produce an unconfined plan");
    };
    let message = error.to_string();
    assert!(message.contains(PROFILES_PATH));
    assert!(message.contains("permission denied"));
    assert!(message.contains("refusing degraded launch"));
}

#[test]
fn missing_securityfs_is_not_permission_denied() -> anyhow::Result<()> {
    for enabled in [false, true] {
        let result = resolve_target(
            &candidates(),
            Err(io::Error::from(io::ErrorKind::NotFound)),
            enabled,
            Some("aa-exec"),
            |_, _| panic!("missing securityfs must not be treated as permission denied"),
        );
        if enabled {
            assert!(result.is_err());
        } else {
            assert_eq!(result?, None);
        }
    }
    Ok(())
}

#[test]
fn unexpected_read_errors_are_propagated() {
    let result = resolve_target(
        &candidates(),
        Err(io::Error::from(io::ErrorKind::InvalidData)),
        true,
        Some("aa-exec"),
        |_, _| panic!("unexpected read failures must not trigger speculative transitions"),
    );
    assert!(result.is_err());
}

#[test]
fn complain_and_kill_modes_refuse_degraded_confinement() {
    for mode in ["complain", "kill", "unconfined"] {
        let result = resolve_target(
            &candidates(),
            Ok(vec![("agent_shell".to_owned(), mode.to_owned())]),
            true,
            Some("aa-exec"),
            |_, _| panic!("non-enforce policies must not be selected"),
        );
        assert!(matches!(result, Err(CordonError::AppArmorUnavailable(_))));
    }
}

#[test]
fn enabled_apparmor_with_readable_but_empty_list_fails_closed() {
    let result = resolve_target(
        &candidates(),
        Ok(Vec::new()),
        true,
        Some("aa-exec"),
        |_, _| panic!("no loaded policies to probe"),
    );
    assert!(matches!(result, Err(CordonError::AppArmorUnavailable(_))));
}

#[test]
fn listed_enforce_profile_must_also_be_attachable() {
    let result = resolve_target(
        &candidates(),
        Ok(vec![("agent_shell".to_owned(), "enforce".to_owned())]),
        true,
        Some("aa-exec"),
        |_, _| Err("transition denied".to_owned()),
    );
    assert!(result.is_err());
}

#[test]
fn missing_utility_cannot_hide_unreadable_list_or_loaded_policy() {
    for loaded in [
        denied(),
        Ok(vec![("agent_shell".to_owned(), "enforce".to_owned())]),
    ] {
        assert!(resolve_target(&candidates(), loaded, true, None, |_, _| unreachable!()).is_err());
    }
}

#[test]
fn microvm_candidates_never_fall_back_to_native_agent_shell() {
    let targets = vec!["cordon_ai_agent_microvm".to_owned()];
    let mut probed = Vec::new();
    let result = resolve_target(&targets, denied(), true, Some("aa-exec"), |_, target| {
        probed.push(target.to_owned());
        Err("missing microvm policy".to_owned())
    });
    assert!(result.is_err());
    assert_eq!(probed, targets);
}

#[test]
fn probe_requires_success_and_exact_enforce_label() {
    for (status, label, accepted) in [
        (0, "agent_shell (enforce)\n", true),
        (0, "agent_shell (complain)\n", false),
        (0, "agent_shell (kill)\n", false),
        (0, "unconfined\n", false),
        (0, "other (enforce)\n", false),
        (0, "agent_shell (enforce)\nother (enforce)\n", false),
        (1, "agent_shell (enforce)\n", false),
    ] {
        let output = Output {
            status: std::process::ExitStatus::from_raw(status << 8),
            stdout: label.as_bytes().to_vec(),
            stderr: Vec::new(),
        };
        assert_eq!(
            verify_probe_output("agent_shell", &output).is_ok(),
            accepted
        );
    }
}

#[test]
fn guard_checks_mode_before_exec_and_handles_profile_as_data() -> anyhow::Result<()> {
    let fixture = std::env::temp_dir().join(format!("cordon-aa-{}", uuid::Uuid::new_v4()));
    let script = ENFORCE_GUARD.replace("/proc/self/attr/current", &fixture.to_string_lossy());
    let target = "profile;not-a-command";
    for (label, accepted) in [
        (format!("{target} (enforce)\n"), true),
        (format!("{target} (enforce)"), true),
        (format!("{target} (complain)\n"), false),
        ("unconfined\n".to_owned(), false),
    ] {
        std::fs::write(&fixture, label)?;
        let output = Command::new("/bin/sh")
            .args([
                "-c",
                &script,
                "cordon-apparmor-guard",
                target,
                "/bin/printf",
                "payload-executed",
            ])
            .output()?;
        assert_eq!(output.status.success(), accepted);
        if accepted {
            assert_eq!(output.stdout, b"payload-executed");
        } else {
            assert_eq!(output.status.code(), Some(125));
            assert_eq!(output.stdout, b"");
            assert!(String::from_utf8_lossy(&output.stderr).contains("refusing launch"));
        }
    }
    std::fs::remove_file(&fixture)?;
    let output = Command::new("/bin/sh")
        .args([
            "-c",
            &script,
            "guard",
            target,
            "/bin/printf",
            "must-not-run",
        ])
        .output()?;
    assert_eq!(output.status.code(), Some(125));
    assert_eq!(output.stdout, b"");
    Ok(())
}

#[test]
fn runtime_keeps_planned_prefix_even_for_now_missing_policy() -> anyhow::Result<()> {
    let profile = crate::profiles::get_profile("airgapped")?;
    let mut plan = crate::sandbox::compile_launch_plan(
        &profile,
        std::path::Path::new("."),
        &["/bin/true".to_owned()],
        &[],
        &[],
    )?;
    let prefix = confinement_prefix(Some("cordon_nonexistent_regression_policy".to_owned()));
    let tail = plan
        .bwrap_argv
        .iter()
        .position(|arg| arg == "--chdir")
        .ok_or_else(|| anyhow::anyhow!("missing workspace tail"))?
        + 3;
    plan.bwrap_argv.truncate(tail);
    plan.bwrap_argv.extend(prefix.clone());
    plan.bwrap_argv.push("/bin/true".to_owned());
    plan.full_argv = plan.bwrap_argv.clone();
    let (live, _) = crate::sandbox::prepare_live_execution_argv(&plan, true, false);
    assert!(
        live.windows(prefix.len())
            .any(|window| window == prefix.as_slice()),
        "runtime must not silently remove aa-exec"
    );
    Ok(())
}

#[test]
fn only_exact_guard_counts_as_confinement() {
    let mut guarded = confinement_prefix(Some("agent_shell".to_owned()));
    guarded.push("/bin/true".to_owned());
    assert!(guarded.windows(9).any(is_cordon_guard));
    let fake = [
        "aa-exec",
        "-p",
        "agent_shell",
        "--",
        "/bin/true",
        "aa-exec",
        "-p",
        "agent_shell",
        "--",
    ]
    .map(str::to_owned);
    assert!(!fake.windows(9).any(is_cordon_guard));
}

#[test]
fn vm_rewrite_strips_only_the_exact_cordon_guard() {
    let mut wrapped = confinement_prefix(Some("agent_shell".to_owned()));
    let command = vec!["/bin/printf".to_owned(), "--chdir".to_owned()];
    wrapped.extend(command.clone());
    assert_eq!(workload_after_confinement(&wrapped), command);
    assert_eq!(workload_after_confinement(&command), command);
    wrapped[6] = "not-the-trusted-guard".to_owned();
    assert_eq!(workload_after_confinement(&wrapped), wrapped);
}

#[test]
fn runtime_never_reinterprets_workload_flags() -> anyhow::Result<()> {
    let profile = crate::profiles::get_profile("airgapped")?;
    let command = [
        "/bin/printf",
        "--ro-bind",
        "/dev/null",
        "/bin/sh",
        "--tmpfs",
        "/masked",
        "--setenv",
        "TMPDIR",
        "/not-a-real-directory",
    ]
    .map(str::to_owned);
    let plan = crate::sandbox::compile_launch_plan(
        &profile,
        std::path::Path::new("."),
        &command,
        &[],
        &[],
    )?;
    let (live, _) = crate::sandbox::prepare_live_execution_argv(&plan, true, false);
    assert!(
        live.ends_with(&command),
        "workload arguments must remain literal"
    );
    Ok(())
}
