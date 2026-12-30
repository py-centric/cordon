//! Bubblewrap (`bwrap`) 5-gate command compiler and host toolchain doctor.

mod apparmor;
mod cgroup;
mod doctor;
mod env;
mod gates;
mod policy;
mod runtime;
#[cfg(test)]
mod tests;

pub(crate) use self::apparmor::workload_after_confinement;
pub use self::apparmor::{
    AGENT_SHELL_APPARMOR_PROFILE, aa_exec_confinement_prefix, aa_exec_microvm_confinement_prefix,
    apparmor_confinement_target, argv_has_confinement, loaded_apparmor_profile_names,
    loaded_apparmor_profiles, parse_loaded_apparmor_profiles, plan_has_confinement,
    rendered_apparmor_profile_name,
};
pub use self::cgroup::{
    ALLOW_UNENFORCED_ENV, build_systemd_run_argv, enforce_resource_limits, quota_properties,
};
pub use self::doctor::run_doctor_checks;
pub use self::env::{SANITIZED_LAUNCHER_PATH, sanitized_command};
pub use self::gates::{
    AGENT_NETNS, L7_PROXY_ADDR, apply_live_argv, effective_gates_applied, l7_proxy_ready,
    netns_usable,
};
pub(crate) use self::policy::find_binary_on_path;
pub use self::policy::{
    FORBIDDEN_RW_EXACT_PATHS, FORBIDDEN_RW_HOME_SECRET_SUBTREES, FORBIDDEN_RW_SYSTEM_PATHS,
    SocketMaskKind, SocketMaskTarget, current_xdg_runtime_dir, fixed_unix_socket_mask_candidates,
    is_unsafe_writable_path, resolve_canonical_paths, unix_socket_mask_candidates,
};
pub use self::runtime::{
    prepare_live_execution_argv, prepare_live_execution_argv_enforced,
    prepare_live_execution_argv_with_runtime,
};

use std::collections::BTreeSet;
use std::path::Path;

use self::env::{apply_binary_masking, apply_ca_overlay};
use crate::domain::{
    CanonicalPath, CordonProfile, DoctorReport, FilesystemMode, NetworkMode, SandboxLaunchPlan,
};
use crate::error::CordonError;
use crate::ports::SandboxCompilerPort;

/// Ubuntu/Debian and RHEL/Arch system CA bundle locations overlaid inside the mount namespace.
pub const SYSTEM_CA_BUNDLE_TARGETS: &[&str] = &[
    "/etc/ssl/certs/ca-certificates.crt",
    "/etc/pki/tls/certs/ca-bundle.crt",
    "/etc/ssl/ca-bundle.pem",
];

fn tmpfs_bytes(megabytes: u32) -> String {
    u64::from(megabytes).saturating_mul(1024 * 1024).to_string()
}

fn normalize_mask_dir(raw: &str) -> Result<String, CordonError> {
    let expanded = crate::config::expand_tilde(raw);
    let trimmed = expanded.trim().trim_end_matches('/');
    if trimmed.is_empty() || trimmed == "/" || !trimmed.starts_with('/') {
        return Err(CordonError::InvalidInput(format!(
            "MASK_DIR '{raw}' must expand to an absolute path other than '/'; refusing to overlay tmpfs"
        )));
    }
    Ok(trimmed.to_owned())
}

/// Compiles a deterministic [`SandboxLaunchPlan`] for the 5-gate isolation pipeline.
pub fn compile_launch_plan(
    profile: &CordonProfile,
    workspace_dir: &Path,
    command: &[String],
    extra_masked_binaries: &[String],
    extra_writable_paths: &[String],
) -> Result<SandboxLaunchPlan, CordonError> {
    compile_launch_plan_with_masks(
        profile,
        workspace_dir,
        command,
        extra_masked_binaries,
        extra_writable_paths,
        &[],
    )
}

/// Compiles a [`SandboxLaunchPlan`] with declarative `MASK_DIR` entries.
pub fn compile_launch_plan_with_masks(
    profile: &CordonProfile,
    workspace_dir: &Path,
    command: &[String],
    extra_masked_binaries: &[String],
    extra_writable_paths: &[String],
    masked_dirs: &[String],
) -> Result<SandboxLaunchPlan, CordonError> {
    if command.is_empty() {
        return Err(CordonError::EmptyCommand);
    }

    let mut combined_writable = profile.extra_rw_binds.clone();
    combined_writable.extend_from_slice(extra_writable_paths);

    let (canonical_ws, readonly_mounts, writable_mounts) =
        resolve_canonical_paths(workspace_dir, &profile.extra_ro_binds, &combined_writable)?;

    let canonical_home = std::env::var("HOME")
        .ok()
        .and_then(|h| CanonicalPath::resolve(Path::new(&h)).ok());

    if profile.filesystem_mode == FilesystemMode::WorkspaceRw {
        let ws_str = canonical_ws.as_str();
        if is_unsafe_writable_path(ws_str, canonical_home.as_ref()) {
            return Err(CordonError::UnsafeWorkspaceMount {
                path: ws_str.to_owned(),
            });
        }
    }

    for rw_mount in &writable_mounts {
        let rw_str = rw_mount.as_str();
        if is_unsafe_writable_path(rw_str, canonical_home.as_ref()) {
            return Err(CordonError::UnsafeWorkspaceMount {
                path: rw_str.to_owned(),
            });
        }
    }

    let mut bwrap_argv: Vec<String> = vec![
        "bwrap".to_owned(),
        "--ro-bind".to_owned(),
        "/".to_owned(),
        "/".to_owned(),
        "--dev".to_owned(),
        "/dev".to_owned(),
        "--proc".to_owned(),
        "/proc".to_owned(),
        "--size".to_owned(),
        tmpfs_bytes(profile.tmpfs_size_mb),
        "--tmpfs".to_owned(),
        "/tmp".to_owned(),
        "--size".to_owned(),
        tmpfs_bytes(profile.tmpfs_size_mb),
        "--tmpfs".to_owned(),
        "/var/tmp".to_owned(),
        "--size".to_owned(),
        tmpfs_bytes(profile.tmpfs_size_mb),
        "--tmpfs".to_owned(),
        "/dev/shm".to_owned(),
        "--cap-drop".to_owned(),
        "ALL".to_owned(),
        "--clearenv".to_owned(),
    ];

    if profile.unshare_pid {
        bwrap_argv.push("--unshare-pid".to_owned());
    }
    if profile.unshare_ipc {
        bwrap_argv.push("--unshare-ipc".to_owned());
    }
    if profile.die_with_parent {
        bwrap_argv.push("--die-with-parent".to_owned());
        bwrap_argv.push("--new-session".to_owned());
    }
    if profile.network_mode == NetworkMode::None {
        bwrap_argv.push("--unshare-net".to_owned());
    }

    if profile.isolate_home_tmpfs
        && let Some(ref home) = canonical_home
    {
        bwrap_argv.extend(["--tmpfs".to_owned(), home.as_str().to_owned()]);
    }

    let ws_flag = match profile.filesystem_mode {
        FilesystemMode::WorkspaceRw => "--bind",
        FilesystemMode::WorkspaceRo | FilesystemMode::StrictRo => "--ro-bind",
    };
    bwrap_argv.extend([
        ws_flag.to_owned(),
        canonical_ws.as_str().to_owned(),
        canonical_ws.as_str().to_owned(),
    ]);

    if profile.filesystem_mode == FilesystemMode::WorkspaceRw && profile.protect_git_dir {
        for sub in [".git", ".git/hooks", ".husky"] {
            let dir = format!("{}/{sub}", canonical_ws.as_str());
            bwrap_argv.extend(["--ro-bind-try".to_owned(), dir.clone(), dir]);
        }
    }

    for mount_path in &readonly_mounts {
        bwrap_argv.extend([
            "--ro-bind".to_owned(),
            mount_path.as_str().to_owned(),
            mount_path.as_str().to_owned(),
        ]);
    }
    for mount_path in &writable_mounts {
        bwrap_argv.extend([
            "--bind".to_owned(),
            mount_path.as_str().to_owned(),
            mount_path.as_str().to_owned(),
        ]);
    }

    if profile.allow_gui_wayland
        && let (Ok(xdg_runtime), Ok(wayland_display)) = (
            std::env::var("XDG_RUNTIME_DIR"),
            std::env::var("WAYLAND_DISPLAY"),
        )
    {
        let sock = format!("{xdg_runtime}/{wayland_display}");
        bwrap_argv.extend(["--ro-bind".to_owned(), sock.clone(), sock]);
    }
    if profile.allow_gpu_dri {
        bwrap_argv.extend([
            "--dev-bind".to_owned(),
            "/dev/dri".to_owned(),
            "/dev/dri".to_owned(),
        ]);
    }

    let mut env_overrides = apply_ca_overlay(profile, canonical_home.as_ref(), &mut bwrap_argv);
    if profile.enable_build_scratch && profile.filesystem_mode == FilesystemMode::WorkspaceRw {
        env_overrides.insert(
            "TMPDIR".to_owned(),
            format!("{}/.cordon-build-tmp", canonical_ws.as_str()),
        );
    }

    let masked_binaries = apply_binary_masking(profile, extra_masked_binaries, &mut bwrap_argv);

    let mut masked_dir_set: BTreeSet<String> = BTreeSet::new();
    for raw_dir in masked_dirs {
        masked_dir_set.insert(normalize_mask_dir(raw_dir)?);
    }
    for masked_dir in &masked_dir_set {
        bwrap_argv.extend(["--tmpfs".to_owned(), masked_dir.clone()]);
    }

    for (key, val) in &env_overrides {
        bwrap_argv.extend(["--setenv".to_owned(), key.clone(), val.clone()]);
    }

    bwrap_argv.extend([
        "--chdir".to_owned(),
        canonical_ws.as_str().to_owned(),
        "--".to_owned(),
    ]);
    // Namespace bootstrap needs capabilities that the workload policy denies.
    // Drop all capabilities, then attach MAC inside the completed sandbox before
    // any workload code executes. Do not grant sys_admin to the workload policy.
    let aa_prefix = aa_exec_confinement_prefix(&profile.name)?;
    bwrap_argv.extend(aa_prefix.iter().cloned());
    bwrap_argv.extend_from_slice(command);

    let (netns_exec_argv, full_argv, gates_applied) =
        build_gates_and_argv(profile, &bwrap_argv, &aa_prefix);

    Ok(SandboxLaunchPlan {
        profile_name: profile.name.clone(),
        workload_kind: profile.kind,
        canonical_workspace: canonical_ws,
        bwrap_argv,
        netns_exec_argv,
        full_argv,
        masked_binaries,
        masked_dirs: masked_dir_set.into_iter().collect(),
        resource_limits: crate::domain::ResourceLimits {
            memory_mb: profile.memory_limit_mb,
            cpu_quota_percent: profile.cpu_quota_percent,
            pids_max: profile.pids_max,
            tmpfs_mb: profile.tmpfs_size_mb,
        },
        env_overrides,
        gates_applied,
        network_mode: profile.network_mode,
        filesystem_mode: profile.filesystem_mode,
        microvm: None,
    })
}

type GateLaunchArgv = (Vec<String>, Vec<String>, Vec<String>);

fn build_gates_and_argv(
    profile: &CordonProfile,
    bwrap_argv: &[String],
    aa_prefix: &[String],
) -> GateLaunchArgv {
    let mut gates_applied = Vec::with_capacity(5);
    let (netns_exec_argv, full_argv) = match profile.network_mode {
        NetworkMode::Inspected | NetworkMode::AllowlistOnly => {
            gates_applied.push(format!(
                "Gate 1: ip netns ({} {})",
                profile.netns_name, profile.sandbox_veth_ip
            ));
            let netns = vec![
                "ip".to_owned(),
                "netns".to_owned(),
                "exec".to_owned(),
                profile.netns_name.clone(),
            ];
            let mut full = netns.clone();
            full.extend_from_slice(bwrap_argv);
            (netns, full)
        }
        NetworkMode::Direct => {
            gates_applied.push("Gate 1: Host Network Namespace (Direct)".to_owned());
            (Vec::new(), bwrap_argv.to_vec())
        }
        NetworkMode::None => {
            gates_applied.push("Gate 1: bwrap --unshare-net (Loopback Airgap)".to_owned());
            (Vec::new(), bwrap_argv.to_vec())
        }
    };

    if aa_prefix.is_empty() {
        gates_applied.push(
            "Gate 2: AppArmor 4.0 Mandatory Access Control LSM (not applied: aa-exec or a loaded cordon/agent_shell profile unavailable)".to_owned(),
        );
    } else {
        gates_applied.push(format!(
            "Gate 2: AppArmor 4.0 Mandatory Access Control LSM (workload attached via aa-exec -p {} after namespace setup and capability drop; enforce mode rechecked before exec)",
            aa_prefix[2]
        ));
    }
    gates_applied.push(format!(
        "Gate 3: Bubblewrap VFS ({:?}) & PID/IPC Isolation",
        profile.filesystem_mode
    ));
    gates_applied.push("Gate 4: Confined Workload Process".to_owned());
    if matches!(
        profile.network_mode,
        NetworkMode::Inspected | NetworkMode::AllowlistOnly
    ) {
        gates_applied.push(format!(
            "Gate 5: veth-host -> tshark Ring Buffer + iptables -> mitmproxy (:{})",
            profile.mitm_port
        ));
    }
    (netns_exec_argv, full_argv, gates_applied)
}

/// Default stateless implementation of [`SandboxCompilerPort`].
#[derive(Debug, Default, Clone, Copy)]
pub struct BwrapSandboxCompiler;

impl SandboxCompilerPort for BwrapSandboxCompiler {
    fn compile_launch_plan(
        &self,
        profile: &CordonProfile,
        workspace_dir: &Path,
        command: &[String],
        extra_masked_binaries: &[String],
        extra_rw_paths: &[String],
    ) -> Result<SandboxLaunchPlan, CordonError> {
        compile_launch_plan(
            profile,
            workspace_dir,
            command,
            extra_masked_binaries,
            extra_rw_paths,
        )
    }

    fn run_doctor_checks(&self) -> DoctorReport {
        run_doctor_checks()
    }
}
