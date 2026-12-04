//! Sandbox path safety policies (`FORBIDDEN_RW_*`), AppArmor `aa-exec` attachment, and Unix socket masking (CH-03 / CH-04).

use std::collections::BTreeSet;
use std::os::unix::fs::MetadataExt;
use std::path::Path;

use crate::domain::CanonicalPath;
use crate::error::CordonError;

/// Resolves workspace and supplementary bind paths into verified [`CanonicalPath`] instances.
pub fn resolve_canonical_paths(
    workspace_dir: &Path,
    readonly_binds: &[String],
    writable_binds: &[String],
) -> Result<(CanonicalPath, Vec<CanonicalPath>, Vec<CanonicalPath>), CordonError> {
    let canonical_workspace = CanonicalPath::resolve(workspace_dir)?;
    let mut readonly_resolved = Vec::with_capacity(readonly_binds.len());
    for raw in readonly_binds {
        readonly_resolved.push(CanonicalPath::resolve(Path::new(raw))?);
    }
    let mut writable_resolved = Vec::with_capacity(writable_binds.len());
    for raw in writable_binds {
        writable_resolved.push(CanonicalPath::resolve(Path::new(raw))?);
    }
    Ok((canonical_workspace, readonly_resolved, writable_resolved))
}

/// Critical system directory roots that must never be mounted read-write as a workspace or extra
/// volume. Rejected by **prefix match** (`Path::starts_with`, component-aware).
pub const FORBIDDEN_RW_SYSTEM_PATHS: &[&str] = &[
    "/etc", "/usr", "/bin", "/sbin", "/lib", "/lib64", "/boot", "/root", "/var", "/opt", "/run",
    "/sys", "/proc", "/dev",
];

/// Filesystem roots forbidden read-write by **exact match only** (`/` and `/home`).
pub const FORBIDDEN_RW_EXACT_PATHS: &[&str] = &["/", "/home"];

/// `$HOME` subtrees holding credentials or secrets that must never be mounted read-write.
pub const FORBIDDEN_RW_HOME_SECRET_SUBTREES: &[&str] = &[
    ".ssh",
    ".aws",
    ".gnupg",
    ".kube",
    ".docker",
    ".netrc",
    ".git-credentials",
    ".config/gh",
    ".config/gcloud",
    ".azure",
    ".local/share/cordon",
    ".mozilla",
];

/// Returns `true` when mounting `path_str` read-write must be rejected as an unsafe workspace
/// or extra writable volume (`CordonError::UnsafeWorkspaceMount`, HTTP 422).
#[must_use]
pub fn is_unsafe_writable_path(path_str: &str, canonical_home: Option<&CanonicalPath>) -> bool {
    let trimmed = if path_str.len() > 1 {
        path_str.trim_end_matches('/')
    } else {
        path_str
    };
    let path = Path::new(trimmed);
    if FORBIDDEN_RW_EXACT_PATHS.contains(&trimmed) {
        return true;
    }
    for root in FORBIDDEN_RW_SYSTEM_PATHS {
        if path.starts_with(root) {
            return true;
        }
    }
    if let Some(home) = canonical_home {
        let home_path = Path::new(home.as_str());
        if path == home_path {
            return true;
        }
        for secret in FORBIDDEN_RW_HOME_SECRET_SUBTREES {
            if path.starts_with(home_path.join(secret)) {
                return true;
            }
        }
    }
    false
}

/// AppArmor profile name of the static `agent-shell` launcher profile shipped under
/// `deploy/apparmor/usr.local.bin.agent-shell`.
pub const AGENT_SHELL_APPARMOR_PROFILE: &str = "agent_shell";

/// Returns the AppArmor profile name rendered for a Cordon profile slug (`ai-agent` -> `cordon_ai_agent`).
#[must_use]
pub fn rendered_apparmor_profile_name(profile_name: &str) -> String {
    format!("cordon_{}", profile_name.replace('-', "_"))
}

/// Parses `/sys/kernel/security/apparmor/profiles` content into `(name, mode)` pairs.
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

/// Reads loaded AppArmor profiles and their kernel mode (`enforce`, `complain`, `kill`).
#[must_use]
pub fn loaded_apparmor_profiles() -> Vec<(String, String)> {
    let Ok(raw) = std::fs::read_to_string("/sys/kernel/security/apparmor/profiles") else {
        return Vec::new();
    };
    parse_loaded_apparmor_profiles(&raw)
}

/// Reads the AppArmor profile names currently loaded in the kernel (securityfs).
#[must_use]
pub fn loaded_apparmor_profile_names() -> Vec<String> {
    loaded_apparmor_profiles()
        .into_iter()
        .map(|(name, _)| name)
        .collect()
}

/// Resolves an AppArmor profile that is loaded in **enforce** mode and can confine this launch.
///
/// Complain-mode profiles are deliberately not accepted as confinement: they report violations
/// without blocking them and must never be attested as an applied gate.
#[must_use]
pub fn apparmor_confinement_target(profile_name: &str) -> Option<String> {
    find_binary_on_path("aa-exec")?;
    let loaded = loaded_apparmor_profiles();
    let rendered = rendered_apparmor_profile_name(profile_name);
    [rendered, AGENT_SHELL_APPARMOR_PROFILE.to_owned()]
        .into_iter()
        .find(|candidate| {
            loaded
                .iter()
                .any(|(loaded_name, mode)| loaded_name == candidate && mode == "enforce")
        })
}

/// Builds the `aa-exec -p <profile> --` confinement prefix for live launches.
#[must_use]
pub fn aa_exec_confinement_prefix(profile_name: &str) -> Vec<String> {
    match apparmor_confinement_target(profile_name) {
        Some(target) => vec![
            "aa-exec".to_owned(),
            "-p".to_owned(),
            target,
            "--".to_owned(),
        ],
        None => Vec::new(),
    }
}

/// Builds the `aa-exec -p cordon_<slug>_microvm --` prefix for Gate 3.5 launches.
#[must_use]
pub fn aa_exec_microvm_confinement_prefix(profile_name: &str) -> Vec<String> {
    if find_binary_on_path("aa-exec").is_none() {
        return Vec::new();
    }
    let target = format!("{}_microvm", rendered_apparmor_profile_name(profile_name));
    if loaded_apparmor_profiles()
        .iter()
        .any(|(name, mode)| name == &target && mode == "enforce")
    {
        vec![
            "aa-exec".to_owned(),
            "-p".to_owned(),
            target,
            "--".to_owned(),
        ]
    } else {
        Vec::new()
    }
}

/// Mask overlay strategy for a host Unix socket that must be unreachable inside the sandbox (CH-03).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SocketMaskKind {
    /// Bind-mount `/dev/null` over the socket file so `connect()` fails with `ENOTSOCK`.
    EmptyFile,
    /// Overlay an empty `tmpfs` covering the socket directory and its sibling sockets.
    EmptyDir,
}

/// A host Unix socket path and the mask overlay applied inside the Bubblewrap mount namespace.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SocketMaskTarget {
    /// Absolute host path of the socket file or socket directory.
    pub path: String,
    /// Overlay strategy applied when the path exists on the host.
    pub kind: SocketMaskKind,
}

/// Host Unix sockets and socket directories masked during live launches (CH-03).
#[must_use]
pub fn unix_socket_mask_candidates(runtime_dir: &str) -> Vec<SocketMaskTarget> {
    let runtime = runtime_dir.trim_end_matches('/');
    vec![
        SocketMaskTarget {
            path: format!("{runtime}/systemd/private"),
            kind: SocketMaskKind::EmptyFile,
        },
        SocketMaskTarget {
            path: format!("{runtime}/bus"),
            kind: SocketMaskKind::EmptyFile,
        },
        SocketMaskTarget {
            path: format!("{runtime}/keyring"),
            kind: SocketMaskKind::EmptyDir,
        },
        SocketMaskTarget {
            path: format!("{runtime}/gcr"),
            kind: SocketMaskKind::EmptyDir,
        },
        SocketMaskTarget {
            path: format!("{runtime}/gnupg"),
            kind: SocketMaskKind::EmptyDir,
        },
        SocketMaskTarget {
            path: format!("{runtime}/podman/podman.sock"),
            kind: SocketMaskKind::EmptyFile,
        },
        SocketMaskTarget {
            path: "/run/dbus/system_bus_socket".to_owned(),
            kind: SocketMaskKind::EmptyFile,
        },
        SocketMaskTarget {
            path: "/run/docker.sock".to_owned(),
            kind: SocketMaskKind::EmptyFile,
        },
        SocketMaskTarget {
            path: "/var/run/docker.sock".to_owned(),
            kind: SocketMaskKind::EmptyFile,
        },
        SocketMaskTarget {
            path: "/run/podman/podman.sock".to_owned(),
            kind: SocketMaskKind::EmptyFile,
        },
        SocketMaskTarget {
            path: "/run/containerd/containerd.sock".to_owned(),
            kind: SocketMaskKind::EmptyFile,
        },
        SocketMaskTarget {
            path: "/var/run/containerd/containerd.sock".to_owned(),
            kind: SocketMaskKind::EmptyFile,
        },
    ]
}

/// Fixed system-wide container and desktop service sockets masked even when no user runtime
/// directory can be resolved.
#[must_use]
pub fn fixed_unix_socket_mask_candidates() -> Vec<SocketMaskTarget> {
    [
        "/run/dbus/system_bus_socket",
        "/run/docker.sock",
        "/var/run/docker.sock",
        "/run/podman/podman.sock",
        "/run/containerd/containerd.sock",
        "/var/run/containerd/containerd.sock",
    ]
    .into_iter()
    .map(|path| SocketMaskTarget {
        path: path.to_owned(),
        kind: SocketMaskKind::EmptyFile,
    })
    .collect()
}

/// Resolves the current user's XDG runtime directory (`$XDG_RUNTIME_DIR`, falling back to `/run/user/<uid>`).
#[must_use]
pub fn current_xdg_runtime_dir() -> Option<String> {
    if let Ok(dir) = std::env::var("XDG_RUNTIME_DIR")
        && !dir.trim().is_empty()
        && Path::new(&dir).is_dir()
    {
        return Some(dir);
    }
    let uid = std::fs::metadata("/proc/self").ok()?.uid();
    let fallback = format!("/run/user/{uid}");
    Path::new(&fallback).is_dir().then_some(fallback)
}

pub(super) fn emit_socket_masks(
    filtered_bwrap: &mut Vec<String>,
    seen_null_masks: &mut BTreeSet<String>,
    xdg_runtime_dir: Option<&str>,
) {
    let mut candidates = fixed_unix_socket_mask_candidates();
    if let Some(runtime_dir) = xdg_runtime_dir {
        candidates.extend(unix_socket_mask_candidates(runtime_dir));
    }
    for target in candidates {
        if std::fs::symlink_metadata(&target.path).is_err() {
            continue;
        }
        let canon = std::fs::canonicalize(&target.path).map_or_else(
            |_| target.path.clone(),
            |c| c.to_string_lossy().into_owned(),
        );
        match target.kind {
            SocketMaskKind::EmptyFile => {
                if seen_null_masks.insert(canon.clone()) {
                    filtered_bwrap.extend(["--ro-bind".to_owned(), "/dev/null".to_owned(), canon]);
                }
            }
            SocketMaskKind::EmptyDir => {
                filtered_bwrap.extend(["--tmpfs".to_owned(), canon]);
            }
        }
    }
}

pub(crate) fn find_binary_on_path(binary: &str) -> Option<String> {
    if let Some(path_var) = std::env::var_os("PATH") {
        for dir in std::env::split_paths(&path_var) {
            let candidate = dir.join(binary);
            if candidate.is_file() {
                return Some(candidate.to_string_lossy().into_owned());
            }
        }
    }
    find_in_fallback_dirs(binary, fallback_dirs(binary))
}

/// Distro locations that install VMM helpers outside `PATH`.
fn fallback_dirs(binary: &str) -> &'static [&'static str] {
    match binary {
        "virtiofsd" => &[
            "/usr/lib",
            "/usr/libexec",
            "/usr/lib/qemu",
            "/usr/local/libexec",
            "/usr/local/lib",
        ],
        "firecracker" => &["/usr/bin", "/usr/local/bin", "/opt/firecracker"],
        "qemu-system-x86_64" => &["/usr/bin", "/usr/sbin", "/usr/local/bin"],
        _ => &[],
    }
}

fn find_in_fallback_dirs(binary: &str, dirs: &[&str]) -> Option<String> {
    dirs.iter()
        .map(|dir| std::path::Path::new(dir).join(binary))
        .find(|candidate| candidate.is_file())
        .map(|candidate| candidate.to_string_lossy().into_owned())
}

#[cfg(test)]
#[path = "policy_tests.rs"]
mod fallback_tests;

#[cfg(test)]
mod tests {
    use std::os::unix::net::UnixListener;

    use super::*;

    #[test]
    fn socket_mask_emitter_covers_empty_file_and_empty_dir_targets() {
        let dir = std::env::temp_dir().join(format!("cordon-policy-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(dir.join("systemd")).unwrap_or_else(|e| panic!("mkdir: {e}"));
        std::fs::create_dir_all(dir.join("keyring")).unwrap_or_else(|e| panic!("mkdir: {e}"));
        let _file = UnixListener::bind(dir.join("systemd/private"))
            .unwrap_or_else(|e| panic!("socket: {e}"));
        let mut argv = Vec::new();
        let mut seen = BTreeSet::new();
        emit_socket_masks(&mut argv, &mut seen, Some(&dir.to_string_lossy()));
        assert!(
            argv.windows(3)
                .any(|w| w[0] == "--ro-bind" && w[1] == "/dev/null")
        );
        assert!(argv.windows(2).any(|w| w[0] == "--tmpfs"));
        let mut fixed_argv = Vec::new();
        let mut fixed_seen = BTreeSet::new();
        emit_socket_masks(&mut fixed_argv, &mut fixed_seen, None);
        assert!(fixed_argv.len() < argv.len() || fixed_argv.is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn binary_lookup_and_runtime_directory_helpers_are_non_panicking() {
        assert!(find_binary_on_path("definitely-missing-cordon-binary").is_none());
        let _ = find_binary_on_path("sh");
        let _ = current_xdg_runtime_dir();
    }

    #[test]
    fn apparmor_prefixes_are_empty_or_well_formed() {
        let prefix = aa_exec_confinement_prefix("ai-agent");
        assert!(prefix.is_empty() || prefix.first().is_some_and(|value| value == "aa-exec"));
        let microvm = aa_exec_microvm_confinement_prefix("ai-agent");
        assert!(microvm.is_empty() || microvm.first().is_some_and(|value| value == "aa-exec"));
    }
}
