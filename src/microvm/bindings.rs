//! Sandbox bindings for the running CLI and VMM helper binaries.

use std::path::PathBuf;

use super::VM_RUNTIME_DIR;

fn cordon_executable() -> String {
    std::env::current_exe()
        .ok()
        .and_then(|p| std::fs::canonicalize(p).ok())
        .map_or_else(|| "cordon".to_owned(), |p| p.to_string_lossy().into_owned())
}

/// Binds the running CLI over `/usr/bin/cordon` inside the sandbox so a binary under a
/// masked path (for example `$HOME/.../target/debug/cordon`) remains executable as the
/// supervisor. The workload AppArmor policy permits execution under `/usr/**` and denies
/// execution under `/tmp/**`; placing the supervisor under `/tmp` made live MicroVM launch
/// fail with `Permission denied`.
pub(super) fn bind_cordon_executable(extra: &mut Vec<String>) -> String {
    let source = cordon_executable();
    let installed = "/usr/bin/cordon";
    let destination = if std::path::Path::new(installed).is_file() {
        installed.to_owned()
    } else {
        // Development hosts without a system install still need a stable path. The
        // caller receives this path; AppArmor will reject /tmp execution, so the
        // installation path is the supported production location.
        format!("{VM_RUNTIME_DIR}/bin/cordon")
    };
    let staged = stage_binary(&source, &staging_path("cordon"));
    if staged == destination {
        return destination;
    }
    extra.extend(["--ro-bind".to_owned(), staged, destination.clone()]);
    destination
}

/// Copies a binary into the sandbox runtime staging directory before bwrap applies the
/// workspace masks. Sources under a masked `$HOME` would otherwise be unavailable when
/// bwrap resolves the bind, leaving an empty placeholder and a misleading `EACCES`.
/// Host-side staging directory outside the sandbox's `/tmp` and `$HOME` masks.
fn staging_path(base: &str) -> String {
    let root = std::env::var_os("XDG_RUNTIME_DIR")
        .map_or_else(|| PathBuf::from("/run/cordon-vmm"), PathBuf::from)
        .join("cordon-vmm");
    let _ = std::fs::create_dir_all(&root);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700));
    }
    root.join(base).to_string_lossy().into_owned()
}

fn stage_binary(source: &str, destination: &str) -> String {
    if source == destination {
        return destination.to_owned();
    }
    if let Some(parent) = std::path::Path::new(destination).parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    if std::fs::copy(source, destination).is_ok() {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(destination, std::fs::Permissions::from_mode(0o755));
        }
        destination.to_owned()
    } else {
        source.to_owned()
    }
}

/// Binds resolved VMM binaries into the sandbox tmpfs so installs outside the exported view
/// (for example `~/.local/bin/firecracker` when `$HOME` is masked) remain runnable.
pub(super) fn bind_vmm_binaries(
    plan: &mut crate::domain::MicroVmExecutionPlan,
    extra: &mut Vec<String>,
) {
    let mut bound = std::collections::BTreeSet::new();
    bind_vmm_argv(&mut plan.vmm_argv, extra, &mut bound);
    if let Some(argv) = plan.virtiofsd_argv.as_mut() {
        bind_vmm_argv(argv, extra, &mut bound);
    }
}

fn bind_vmm_argv(
    argv: &mut [String],
    extra: &mut Vec<String>,
    bound: &mut std::collections::BTreeSet<String>,
) {
    let Some(name) = argv.first().cloned() else {
        return;
    };
    let Some(mut resolved) = crate::sandbox::find_binary_on_path(&name) else {
        return;
    };
    let base = std::path::Path::new(&resolved)
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or("vmm")
        .to_owned();
    if base == "firecracker"
        && let Some(system) = ["/usr/lib/cordon/firecracker", "/usr/bin/firecracker"]
            .into_iter()
            .find(|path| std::path::Path::new(path).is_file())
    {
        system.clone_into(&mut resolved);
    }
    // Binaries already under /usr are covered by the workload AppArmor `/usr/** rix`
    // rule. Executing a bind from /tmp is denied by the BYOB defense, so keep the
    // installed path for qemu-system-x86_64 and virtiofsd.
    if resolved.starts_with("/usr/") {
        argv[0] = resolved;
        return;
    }
    // Firecracker commonly lives under ~/.local/bin, which is masked in the sandbox.
    // Bind it over the existing read-only guest-init path, which is unused by
    // Firecracker block guests but is covered by `/usr/** rix`.
    let staged_path = staging_path(&base);
    let dest = if base == "firecracker"
        && std::path::Path::new("/usr/lib/cordon/cordon-guest-init").is_file()
    {
        "/usr/lib/cordon/cordon-guest-init".to_owned()
    } else {
        staged_path.clone()
    };
    if bound.insert(dest.clone()) {
        let staged = stage_binary(&resolved, &staged_path);
        extra.extend(["--ro-bind".to_owned(), staged, dest.clone()]);
    }
    argv[0] = dest;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn supervisor_bind_prefers_the_apparmor_permitted_install_path() {
        if std::path::Path::new("/usr/bin/cordon").is_file() {
            let mut extra = Vec::new();
            let destination = bind_cordon_executable(&mut extra);
            assert_eq!(destination, "/usr/bin/cordon");
            assert!(extra.iter().any(|arg| arg == "--ro-bind"));
            assert!(!destination.starts_with("/tmp/"));
        }
    }
}
