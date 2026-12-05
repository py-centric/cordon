use std::path::Path;

use super::*;
use crate::domain::CanonicalPath;
use crate::error::CordonError;

fn test_home() -> CanonicalPath {
    CanonicalPath::from_trusted_static("/home/tester")
}

#[test]
fn rw_guard_rejects_system_roots_by_prefix() {
    let home = test_home();
    for forbidden in [
        "/etc",
        "/etc/cron.d",
        "/usr/local",
        "/bin",
        "/sbin",
        "/lib",
        "/boot",
        "/root",
        "/root/X",
        "/var",
        "/var/tmp/work",
        "/opt",
        "/opt/builds",
        "/run",
        "/sys",
        "/proc",
        "/dev",
        "/",
        "/home",
    ] {
        assert!(
            is_unsafe_writable_path(forbidden, Some(&home)),
            "expected rejection for '{forbidden}'"
        );
    }
}

#[test]
fn rw_guard_rejects_home_and_secret_subtrees() {
    let home = test_home();
    for forbidden in [
        "/home/tester",
        "/home/tester/",
        "/home/tester/.ssh",
        "/home/tester/.ssh/keys",
        "/home/tester/.aws",
        "/home/tester/.gnupg",
        "/home/tester/.kube",
        "/home/tester/.docker",
        "/home/tester/.netrc",
        "/home/tester/.git-credentials",
        "/home/tester/.config/gh",
        "/home/tester/.config/gcloud/x",
        "/home/tester/.azure",
        "/home/tester/.local/share/cordon",
        "/home/tester/.mozilla",
    ] {
        assert!(
            is_unsafe_writable_path(forbidden, Some(&home)),
            "expected rejection for '{forbidden}'"
        );
    }
}

#[test]
fn rw_guard_allows_workspaces_under_home() {
    let home = test_home();
    for allowed in [
        "/home/tester/Projects/cordon",
        "/home/tester/Projects",
        "/home/tester/.cache",
        "/home/tester/.config/opencode",
        "/home/tester/.local/share/opencode",
        "/home/tester/.sshrc",
        "/mnt/data",
        "/srv/build",
    ] {
        assert!(
            !is_unsafe_writable_path(allowed, Some(&home)),
            "expected allowance for '{allowed}'"
        );
    }
}

#[test]
fn mask_dir_tmpfs_is_emitted_after_all_binds() {
    let Ok(profile) = crate::profiles::get_profile("ai-agent") else {
        panic!("ai-agent profile missing");
    };
    let masked = vec!["/opt/agent-masked".to_owned()];
    let Ok(plan) = compile_launch_plan_with_masks(
        &profile,
        Path::new("."),
        &["true".to_owned()],
        &[],
        &[],
        &masked,
    ) else {
        panic!("compile_launch_plan_with_masks failed");
    };

    let mut last_bind_idx = 0usize;
    let mut tmpfs_idx = None;
    let mut chdir_idx = None;
    let mut idx = 0usize;
    while idx < plan.bwrap_argv.len() {
        match plan.bwrap_argv[idx].as_str() {
            "--bind" | "--ro-bind" | "--ro-bind-try" | "--dev-bind" => {
                last_bind_idx = idx;
                idx += 3;
            }
            "--tmpfs" => {
                if plan.bwrap_argv[idx + 1] == "/opt/agent-masked" {
                    tmpfs_idx = Some(idx);
                }
                idx += 2;
            }
            "--setenv" => idx += 3,
            "--chdir" => {
                chdir_idx = Some(idx);
                idx += 1;
            }
            _ => idx += 1,
        }
    }
    let (Some(tmpfs_idx), Some(chdir_idx)) = (tmpfs_idx, chdir_idx) else {
        panic!("masked dir tmpfs or --chdir missing from bwrap argv");
    };
    assert!(tmpfs_idx > last_bind_idx, "tmpfs must follow every bind");
    assert!(tmpfs_idx < chdir_idx);
}

#[test]
fn mask_dir_rejects_relative_and_root_entries() {
    let Ok(profile) = crate::profiles::get_profile("untrusted-code") else {
        panic!("untrusted-code profile missing");
    };
    for bad in ["/", "relative/dir", ""] {
        let result = compile_launch_plan_with_masks(
            &profile,
            Path::new("."),
            &["true".to_owned()],
            &[],
            &[],
            &[bad.to_owned()],
        );
        assert!(
            matches!(result, Err(CordonError::InvalidInput(_))),
            "expected InvalidInput for MASK_DIR '{bad}'"
        );
    }
}

#[test]
fn gates_applied_gate2_is_honest() {
    let Ok(profile) = crate::profiles::get_profile("ai-agent") else {
        panic!("ai-agent profile missing");
    };
    let Ok(plan) = compile_launch_plan(&profile, Path::new("."), &["true".to_owned()], &[], &[])
    else {
        panic!("compile_launch_plan failed");
    };
    let gate2 = plan.gates_applied.iter().find(|g| g.starts_with("Gate 2"));
    let gate2 = gate2.map(String::as_str).unwrap_or_default();
    assert!(!gate2.is_empty(), "Gate 2 entry must always report status");
    let attached = plan_has_confinement(&plan);
    if attached {
        assert!(
            gate2.contains("aa-exec"),
            "applied gate must name the wrapper"
        );
    } else {
        assert!(
            gate2.contains("not applied"),
            "unattached gate must be marked not applied"
        );
    }
}

#[test]
fn socket_mask_candidates_cover_host_service_sockets() {
    let targets = unix_socket_mask_candidates("/run/user/1000");
    let paths: Vec<&str> = targets.iter().map(|t| t.path.as_str()).collect();
    for expected in [
        "/run/user/1000/systemd/private",
        "/run/user/1000/bus",
        "/run/user/1000/keyring",
        "/run/user/1000/gcr",
        "/run/dbus/system_bus_socket",
        "/run/docker.sock",
        "/var/run/docker.sock",
    ] {
        assert!(
            paths.contains(&expected),
            "missing socket mask for {expected}"
        );
    }
}

#[test]
fn socket_candidates_include_rootless_podman_and_apparmor_names_are_stable() {
    let targets = unix_socket_mask_candidates("/run/user/4242");
    assert!(
        targets
            .iter()
            .any(|target| target.path == "/run/user/4242/podman/podman.sock")
    );
    assert_eq!(
        rendered_apparmor_profile_name("ai-agent"),
        "cordon_ai_agent"
    );
    assert_eq!(
        rendered_apparmor_profile_name("untrusted-code"),
        "cordon_untrusted_code"
    );
    let home = test_home();
    assert!(is_unsafe_writable_path("/", None));
    assert!(is_unsafe_writable_path("/home/tester/", Some(&home)));
    assert!(is_unsafe_writable_path(
        "/home/tester/.ssh/keys",
        Some(&home)
    ));
    assert!(!is_unsafe_writable_path("/home/tester2", Some(&home)));
    assert!(!is_unsafe_writable_path("/srv/work", None));
}

#[test]
fn apparmor_profile_parser_preserves_kernel_mode_and_skips_malformed_lines() {
    let parsed = parse_loaded_apparmor_profiles(
        "cordon_ai_agent (enforce)\nagent_shell (complain)\nmalformed line\ncordon_x (kill)\n",
    );
    assert_eq!(
        parsed,
        vec![
            ("cordon_ai_agent".to_owned(), "enforce".to_owned()),
            ("agent_shell".to_owned(), "complain".to_owned()),
            ("cordon_x".to_owned(), "kill".to_owned()),
        ]
    );
    assert_eq!(parse_loaded_apparmor_profiles(""), Vec::new());
}

#[test]
fn fixed_socket_masks_cover_container_services_without_runtime_dir() {
    let candidates = fixed_unix_socket_mask_candidates();
    let paths: Vec<&str> = candidates
        .iter()
        .map(|target| target.path.as_str())
        .collect();
    for expected in [
        "/run/dbus/system_bus_socket",
        "/run/docker.sock",
        "/run/podman/podman.sock",
        "/run/containerd/containerd.sock",
    ] {
        assert!(paths.contains(&expected), "missing fixed mask {expected}");
    }
}

#[test]
fn doctor_reports_confinement_status() {
    let report = run_doctor_checks();
    let apparmor_enabled = report
        .checks
        .iter()
        .any(|c| c.name == "kernel_apparmor_lsm" && c.passed);
    assert!(
        report
            .checks
            .iter()
            .any(|c| c.name == "apparmor_confinement" && c.required == apparmor_enabled)
    );
    assert!(report.checks.iter().any(|c| c.name == "apparmor_aa_exec"));
    for name in ["agent_net_netns", "l7_proxy_ready", "full_five_gate_ready"] {
        assert!(
            report.checks.iter().any(|check| check.name == name),
            "doctor must report {name}"
        );
    }
}

#[test]
fn policy_unsafe_writable_paths_and_canonical_resolution() -> anyhow::Result<()> {
    let tmp = std::env::temp_dir().join(format!("cordon-pol-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&tmp)?;
    let home = CanonicalPath::resolve(&tmp)?;
    assert!(is_unsafe_writable_path("/", Some(&home)));
    assert!(is_unsafe_writable_path("/home", Some(&home)));
    assert!(is_unsafe_writable_path("/etc/passwd", Some(&home)));
    assert!(is_unsafe_writable_path(home.as_str(), Some(&home)));
    let ssh_dir = format!("{}/.ssh", home.as_str());
    assert!(is_unsafe_writable_path(&ssh_dir, Some(&home)));
    let safe_ws = format!("{}/project", home.as_str());
    assert!(!is_unsafe_writable_path(&safe_ws, Some(&home)));

    let ro = vec![tmp.to_string_lossy().into_owned()];
    let rw = vec![tmp.to_string_lossy().into_owned()];
    let resolved = resolve_canonical_paths(&tmp, &ro, &rw)?;
    assert_eq!(resolved.1.len(), 1);
    assert_eq!(resolved.2.len(), 1);
    let _ = std::fs::remove_dir_all(&tmp);
    Ok(())
}

#[test]
fn policy_apparmor_helpers_and_socket_masks() -> anyhow::Result<()> {
    assert_eq!(
        rendered_apparmor_profile_name("ai-agent"),
        "cordon_ai_agent"
    );
    let _ = loaded_apparmor_profile_names();
    let _ = apparmor_confinement_target("ai-agent");
    let _ = aa_exec_confinement_prefix("ai-agent");
    let _ = aa_exec_microvm_confinement_prefix("ai-agent");
    let _ = current_xdg_runtime_dir();

    let tmp = std::env::temp_dir().join(format!("cordon-sock-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(tmp.join("keyring"))?;
    std::fs::write(tmp.join("bus"), b"")?;
    let mut bwrap = Vec::new();
    let mut seen = std::collections::BTreeSet::new();
    super::policy::emit_socket_masks(&mut bwrap, &mut seen, Some(&tmp.to_string_lossy()));
    assert!(bwrap.iter().any(|a| a == "--ro-bind"));
    assert!(bwrap.iter().any(|a| a == "--tmpfs"));

    let mut empty = Vec::new();
    super::policy::emit_socket_masks(&mut empty, &mut seen, None);
    assert_eq!(empty.len(), 0);
    let _ = std::fs::remove_dir_all(&tmp);
    Ok(())
}
