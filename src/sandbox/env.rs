//! Trusted launcher environment, CA overlay, and binary masking helpers.

use std::collections::{BTreeMap, BTreeSet};
use std::process::Command;

use super::SYSTEM_CA_BUNDLE_TARGETS;
use crate::domain::{CanonicalPath, CordonProfile, NetworkMode};

/// Minimal host `PATH` used to locate the trusted launcher chain (`ip`, `aa-exec`, `bwrap`).
pub const SANITIZED_LAUNCHER_PATH: &str =
    "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin";

/// Builds a [`Command`] with a cleared environment and only trusted launcher variables.
///
/// The sandbox child receives its own allowlist through Bubblewrap `--clearenv` and
/// `--setenv`; this sanitization prevents caller-exported credentials from reaching the
/// launcher process itself.
#[must_use]
pub fn sanitized_command(program: &str, args: &[String]) -> Command {
    let mut command = Command::new(program);
    command.args(args).env_clear();
    command.env("PATH", SANITIZED_LAUNCHER_PATH);
    command.env(
        "LANG",
        std::env::var("LANG").unwrap_or_else(|_| "C.UTF-8".to_owned()),
    );
    command.env(
        "TERM",
        std::env::var("TERM").unwrap_or_else(|_| "xterm-256color".to_owned()),
    );
    if let Ok(home) = std::env::var("HOME") {
        command.env("HOME", home);
    }
    for key in ["XDG_RUNTIME_DIR", "DBUS_SESSION_BUS_ADDRESS"] {
        if let Ok(value) = std::env::var(key) {
            command.env(key, value);
        }
    }
    command
}

pub(super) fn apply_ca_overlay(
    profile: &CordonProfile,
    canonical_home: Option<&CanonicalPath>,
    bwrap_argv: &mut Vec<String>,
) -> BTreeMap<String, String> {
    let mut env_overrides = BTreeMap::new();
    env_overrides.insert("CORDON_SANDBOX".to_owned(), "1".to_owned());
    env_overrides.insert("CORDON_PROFILE".to_owned(), profile.name.clone());
    env_overrides.insert("PATH".to_owned(), SANITIZED_LAUNCHER_PATH.to_owned());
    env_overrides.insert(
        "HOME".to_owned(),
        canonical_home.map_or_else(|| "/tmp".to_owned(), |home| home.as_str().to_owned()),
    );
    env_overrides.insert(
        "USER".to_owned(),
        std::env::var("USER").unwrap_or_else(|_| "cordon".to_owned()),
    );
    env_overrides.insert(
        "LOGNAME".to_owned(),
        std::env::var("LOGNAME").unwrap_or_else(|_| "cordon".to_owned()),
    );
    env_overrides.insert(
        "TERM".to_owned(),
        std::env::var("TERM").unwrap_or_else(|_| "xterm-256color".to_owned()),
    );
    env_overrides.insert(
        "LANG".to_owned(),
        std::env::var("LANG").unwrap_or_else(|_| "C.UTF-8".to_owned()),
    );

    if matches!(
        profile.network_mode,
        NetworkMode::Inspected | NetworkMode::AllowlistOnly
    ) {
        for ca_target in SYSTEM_CA_BUNDLE_TARGETS {
            bwrap_argv.extend([
                "--ro-bind".to_owned(),
                profile.ca_bundle_source.clone(),
                (*ca_target).to_owned(),
            ]);
        }
        let primary_ca_target = SYSTEM_CA_BUNDLE_TARGETS[0];
        for key in [
            "SSL_CERT_FILE",
            "REQUESTS_CA_BUNDLE",
            "NODE_EXTRA_CA_CERTS",
            "CURL_CA_BUNDLE",
            "DENO_CERT",
        ] {
            env_overrides.insert(key.to_owned(), primary_ca_target.to_owned());
        }
        env_overrides.insert("RUSTLS_NATIVE_CERTS".to_owned(), "1".to_owned());
    }
    env_overrides
}

pub(super) fn apply_binary_masking(
    profile: &CordonProfile,
    extra_masked_binaries: &[String],
    bwrap_argv: &mut Vec<String>,
) -> Vec<String> {
    let mut masked_set = BTreeSet::new();
    for bin in &profile.denied_binaries {
        masked_set.insert(bin.clone());
    }
    for bin in extra_masked_binaries {
        masked_set.insert(bin.clone());
    }
    let masked_binaries: Vec<String> = masked_set.into_iter().collect();
    for bin_path in &masked_binaries {
        bwrap_argv.extend([
            "--ro-bind-try".to_owned(),
            "/dev/null".to_owned(),
            bin_path.clone(),
        ]);
    }
    masked_binaries
}
