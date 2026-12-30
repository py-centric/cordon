//! Shared TUI launch helpers.

use std::path::Path;

/// Returns the preferred sandbox shell command for the current host.
pub(super) fn sandbox_shell_argv() -> Vec<String> {
    if Path::new("/bin/bash").exists() {
        vec!["/bin/bash".to_owned(), "--norc".to_owned()]
    } else {
        vec!["/bin/sh".to_owned()]
    }
}

/// Injects a themed prompt into a compiled Bubblewrap plan.
pub(super) fn inject_shell_prompt(plan: &mut crate::domain::SandboxLaunchPlan, profile: &str) {
    let ps1 = format!("[cordon:{profile}:\\W]\\$ ");
    if let Some(pos) = plan.bwrap_argv.iter().position(|arg| arg == "--chdir") {
        plan.bwrap_argv.insert(pos, ps1);
        plan.bwrap_argv.insert(pos, "PS1".to_owned());
        plan.bwrap_argv.insert(pos, "--setenv".to_owned());
    }
}
