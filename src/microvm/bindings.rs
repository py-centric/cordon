//! Sandbox bindings for the running CLI and VMM helper binaries.

use super::VM_RUNTIME_DIR;

fn cordon_executable() -> String {
    std::env::current_exe()
        .ok()
        .and_then(|p| std::fs::canonicalize(p).ok())
        .map_or_else(|| "cordon".to_owned(), |p| p.to_string_lossy().into_owned())
}

/// Binds the running CLI into the sandbox runtime directory so a binary under a masked
/// path (for example `$HOME/.../target/debug/cordon`) remains executable as the supervisor.
pub(super) fn bind_cordon_executable(extra: &mut Vec<String>) -> String {
    let source = cordon_executable();
    let destination = format!("{VM_RUNTIME_DIR}/bin/cordon");
    if source == destination {
        return destination;
    }
    let _ = std::fs::create_dir_all(format!("{VM_RUNTIME_DIR}/bin"));
    let _ = std::fs::OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(false)
        .open(&destination);
    extra.extend(["--ro-bind".to_owned(), source, destination.clone()]);
    destination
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
    let Some(resolved) = crate::sandbox::find_binary_on_path(&name) else {
        return;
    };
    let base = std::path::Path::new(&resolved)
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or("vmm");
    let dest = format!("{VM_RUNTIME_DIR}/bin/{base}");
    if bound.insert(dest.clone()) {
        // The runtime canonicalizes both sides of a bind before emitting it, so the
        // sandbox-side destination must also exist on the host path.
        let _ = std::fs::create_dir_all(format!("{VM_RUNTIME_DIR}/bin"));
        let _ = std::fs::OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(false)
            .open(&dest);
        extra.extend(["--ro-bind".to_owned(), resolved, dest.clone()]);
    }
    argv[0] = dest;
}
