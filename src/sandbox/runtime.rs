//! Live host execution argv adapter for Bubblewrap (`bwrap`) launch plans.

use std::collections::BTreeSet;

use super::SYSTEM_CA_BUNDLE_TARGETS;
use super::gates::{L7_PROXY_ADDR, l7_proxy_ready, select_netns};
use super::policy::{current_xdg_runtime_dir, emit_socket_masks};
use crate::domain::{NetworkMode, SandboxLaunchPlan, WorkloadKind};

/// Adapts a compiled [`SandboxLaunchPlan`] for live host execution (`cordon run`, `cordon shell`, `cordon repl`).
#[must_use]
pub fn prepare_live_execution_argv(
    plan: &SandboxLaunchPlan,
    force_offline: bool,
    force_host_net: bool,
) -> (Vec<String>, Option<String>) {
    let runtime_dir = current_xdg_runtime_dir();
    prepare_live_execution_argv_with_runtime(
        plan,
        force_offline,
        force_host_net,
        runtime_dir.as_deref(),
    )
}

/// Prepares a live argv and enforces the plan's cgroup v2 resource quotas.
pub fn prepare_live_execution_argv_enforced(
    plan: &SandboxLaunchPlan,
    force_offline: bool,
    force_host_net: bool,
) -> Result<(Vec<String>, Option<String>), crate::error::CordonError> {
    // This common live path covers CLI, REPL, and TUI launches.
    if std::env::var("CORDON_REQUIRE_APPARMOR").is_ok_and(|value| value == "1")
        && !super::apparmor::plan_has_confinement(plan)
    {
        return Err(crate::error::CordonError::InvalidInput(
            "CORDON_REQUIRE_APPARMOR=1 but no enforce-mode AppArmor profile is attachable; refusing degraded live launch".to_owned(),
        ));
    }
    let (argv, notice) = prepare_live_execution_argv(plan, force_offline, force_host_net);
    let (argv, quota_notice) = super::cgroup::enforce_resource_limits(plan, argv)?;
    let combined = match (notice, quota_notice) {
        (Some(left), Some(right)) => Some(format!("{left}; {right}")),
        (Some(notice), None) | (None, Some(notice)) => Some(notice),
        (None, None) => None,
    };
    Ok((argv, combined))
}

/// [`prepare_live_execution_argv`] with an explicit XDG runtime directory for socket masking.
#[must_use]
pub fn prepare_live_execution_argv_with_runtime(
    plan: &SandboxLaunchPlan,
    force_offline: bool,
    force_host_net: bool,
    xdg_runtime_dir: Option<&str>,
) -> (Vec<String>, Option<String>) {
    let (use_netns, mut fallback_notice) = select_netns(plan, force_offline, force_host_net);
    if use_netns
        && matches!(
            plan.network_mode,
            NetworkMode::Inspected | NetworkMode::AllowlistOnly
        )
        && !l7_proxy_ready()
    {
        fallback_notice = Some(format!(
            "netns '{}' is active but the L7 proxy {L7_PROXY_ADDR} is not reachable; Gate 5 inspection is not active; iptables keeps uninspected traffic fail-closed",
            plan.netns_exec_argv[3]
        ));
    }

    let ca_env_keys = [
        "SSL_CERT_FILE",
        "REQUESTS_CA_BUNDLE",
        "NODE_EXTRA_CA_CERTS",
        "CURL_CA_BUNDLE",
        "DENO_CERT",
    ];
    let mut ca_bundle_present = use_netns;
    let mut filtered_bwrap: Vec<String> = Vec::with_capacity(plan.bwrap_argv.len() + 32);
    let mut seen_null_masks: BTreeSet<String> = BTreeSet::new();
    let mut dropped_microvm_image: Option<String> = None;
    let canonical_home = std::env::var("HOME")
        .ok()
        .and_then(|h| std::fs::canonicalize(h).ok());
    let has_home_tmpfs = canonical_home
        .as_ref()
        .is_some_and(|home| has_home_tmpfs_before_tail(&plan.bwrap_argv, &home.to_string_lossy()));
    let mut idx = 0;
    let raw = &plan.bwrap_argv;

    while idx < raw.len() {
        let token = &raw[idx];
        if (token == "--ro-bind"
            || token == "--ro-bind-try"
            || token == "--bind"
            || token == "--dev-bind")
            && idx + 2 < raw.len()
        {
            let src = &raw[idx + 1];
            let dst = &raw[idx + 2];
            if token == "--ro-bind" && src == "/dev/null" {
                if let Ok(canon_dst) = std::fs::canonicalize(dst)
                    && canon_dst.is_file()
                {
                    let canon_str = canon_dst.to_string_lossy().into_owned();
                    let file_name = canon_dst
                        .file_name()
                        .and_then(|n| n.to_str())
                        .unwrap_or_default();
                    let is_shared_multicall = matches!(
                        file_name,
                        "busybox" | "coreutils" | "toybox" | "bash" | "sh" | "zsh" | "fish"
                    );
                    if !is_shared_multicall && seen_null_masks.insert(canon_str.clone()) {
                        filtered_bwrap.extend([token.clone(), src.clone(), canon_str]);
                    }
                }
                idx += 3;
                continue;
            }
            if token == "--ro-bind" && SYSTEM_CA_BUNDLE_TARGETS.contains(&dst.as_str()) {
                if use_netns
                    && let (Ok(canon_src), Ok(canon_dst)) =
                        (std::fs::canonicalize(src), std::fs::canonicalize(dst))
                {
                    filtered_bwrap.extend([
                        token.clone(),
                        canon_src.to_string_lossy().into_owned(),
                        canon_dst.to_string_lossy().into_owned(),
                    ]);
                } else if dst == SYSTEM_CA_BUNDLE_TARGETS[0] {
                    ca_bundle_present = false;
                }
                idx += 3;
                continue;
            }
            if dst == "/" {
                filtered_bwrap.extend([token.clone(), src.clone(), dst.clone()]);
                idx += 3;
                continue;
            }
            if let (Ok(canon_src), Ok(canon_dst)) =
                (std::fs::canonicalize(src), std::fs::canonicalize(dst))
            {
                let bind_flag = if token == "--ro-bind-try" {
                    "--ro-bind".to_owned()
                } else {
                    token.clone()
                };
                filtered_bwrap.extend([
                    bind_flag,
                    canon_src.to_string_lossy().into_owned(),
                    canon_dst.to_string_lossy().into_owned(),
                ]);
            } else if src.contains("/kernels/") || src.contains("/images/") {
                dropped_microvm_image = Some(src.clone());
            }
            idx += 3;
            continue;
        }

        if token == "--tmpfs"
            && idx + 1 < raw.len()
            && plan.masked_dirs.iter().any(|dir| dir == &raw[idx + 1])
        {
            // Declarative masks are re-emitted after runtime agent-state binds below.
            idx += 2;
            continue;
        }

        if token == "--setenv" && idx + 2 < raw.len() {
            let key = &raw[idx + 1];
            let val = &raw[idx + 2];
            if !ca_bundle_present && ca_env_keys.contains(&key.as_str()) {
                idx += 3;
                continue;
            }
            if key == "TMPDIR" {
                let _ = std::fs::create_dir_all(val);
            }
            filtered_bwrap.extend([token.clone(), key.clone(), val.clone()]);
            idx += 3;
            continue;
        }

        if token == "--chdir" {
            let fail_closed_net = force_offline
                || (!use_netns
                    && !force_host_net
                    && matches!(
                        plan.network_mode,
                        NetworkMode::Inspected | NetworkMode::AllowlistOnly
                    ));
            if fail_closed_net && !filtered_bwrap.iter().any(|a| a == "--unshare-net") {
                filtered_bwrap.push("--unshare-net".to_owned());
            }
            emit_home_secret_and_agent_mounts(
                &mut filtered_bwrap,
                &mut seen_null_masks,
                has_home_tmpfs,
                plan.workload_kind,
            );
            emit_socket_masks(&mut filtered_bwrap, &mut seen_null_masks, xdg_runtime_dir);
            for masked_dir in &plan.masked_dirs {
                filtered_bwrap.extend(["--tmpfs".to_owned(), masked_dir.clone()]);
            }
            // The remaining tail is workspace, separator, trusted AppArmor
            // launcher and workload data. Never reinterpret workload arguments
            // as mount/env flags, or rediscover and drop the planned MAC guard.
            filtered_bwrap.extend_from_slice(&raw[idx..]);
            break;
        }

        filtered_bwrap.push(token.clone());
        idx += 1;
    }

    let mut final_argv: Vec<String> = Vec::with_capacity(plan.full_argv.len());
    if use_netns {
        final_argv.extend(plan.netns_exec_argv.clone());
    }
    final_argv.extend(filtered_bwrap);

    if let Some(path) = dropped_microvm_image {
        let notice = format!(
            "MicroVM image '{path}' is missing or unreadable; the sandboxed VMM cannot bind it. Check image-root permissions and rebuild from deploy/microvm/kernel.config when needed"
        );
        fallback_notice = Some(match fallback_notice {
            Some(existing) => format!("{existing}; {notice}"),
            None => notice,
        });
    }
    (final_argv, fallback_notice)
}

/// Detects a home tmpfs only among Bubblewrap options, never workload arguments.
pub(super) fn has_home_tmpfs_before_tail(argv: &[String], home: &str) -> bool {
    let options_end = argv
        .iter()
        .position(|arg| arg == "--chdir")
        .unwrap_or(argv.len());
    argv[..options_end]
        .windows(2)
        .any(|window| window[0] == "--tmpfs" && window[1] == home)
}

fn emit_home_secret_and_agent_mounts(
    filtered_bwrap: &mut Vec<String>,
    seen_null_masks: &mut BTreeSet<String>,
    has_home_tmpfs: bool,
    workload_kind: WorkloadKind,
) {
    if has_home_tmpfs {
        return;
    }
    let Ok(home) = std::env::var("HOME") else {
        return;
    };
    // Writable agent state must be emitted before the mask overlays below so a
    // broad MASK_DIR or secret subtree can never be re-exposed by a later bind.
    if workload_kind == WorkloadKind::AiAgent {
        for agent_rel in [
            ".config/opencode",
            ".local/share/opencode",
            ".local/state/opencode",
            ".cache/opencode",
        ] {
            let agent_dir = format!("{home}/{agent_rel}");
            let _ = std::fs::create_dir_all(&agent_dir);
            if let Ok(canon_dir) = std::fs::canonicalize(&agent_dir)
                && canon_dir.is_dir()
            {
                let canon_str = canon_dir.to_string_lossy().into_owned();
                filtered_bwrap.extend(["--bind".to_owned(), canon_str.clone(), canon_str]);
            }
        }
    }
    for secret_rel in [
        ".ssh",
        ".gnupg",
        ".aws",
        ".kube",
        ".config/gcloud",
        ".azure",
        ".config/gh",
        ".mozilla",
    ] {
        let secret_dir = format!("{home}/{secret_rel}");
        if let Ok(canon_dir) = std::fs::canonicalize(&secret_dir)
            && canon_dir.is_dir()
        {
            filtered_bwrap.extend([
                "--tmpfs".to_owned(),
                canon_dir.to_string_lossy().into_owned(),
            ]);
        }
    }
    for secret_file_rel in [
        ".docker/config.json",
        ".git-credentials",
        ".npmrc",
        ".pypirc",
        ".cargo/credentials.toml",
        ".netrc",
        ".config/gh/hosts.yml",
        ".mitmproxy/mitmproxy-ca.pem",
        ".mitmproxy/mitmproxy-ca.p12",
    ] {
        let secret_file = format!("{home}/{secret_file_rel}");
        if let Ok(canon_file) = std::fs::canonicalize(&secret_file)
            && canon_file.is_file()
        {
            let canon_str = canon_file.to_string_lossy().into_owned();
            if seen_null_masks.insert(canon_str.clone()) {
                filtered_bwrap.extend(["--ro-bind".to_owned(), "/dev/null".to_owned(), canon_str]);
            }
        }
    }
}
