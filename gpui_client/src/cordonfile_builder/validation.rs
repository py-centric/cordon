//! Safe, lossless subset of `src/config/cordonfile.rs` and `src/config/mod.rs`.
//!
//! The backend does not JSON-unescape values. Do not invent escaping here.
//! Values which its trim/split grammar cannot roundtrip must stay in raw mode.

pub(super) const RESERVED_ENV_KEYS: &[&str] = &[
    "SSL_CERT_FILE",
    "SSL_CERT_DIR",
    "REQUESTS_CA_BUNDLE",
    "CURL_CA_BUNDLE",
    "NODE_EXTRA_CA_CERTS",
    "DENO_CERT",
    "RUSTLS_NATIVE_CERTS",
    "CARGO_HTTP_CAINFO",
    "GIT_SSL_CAINFO",
    "GIT_SSL_CAPATH",
    "HTTPS_PROXY",
    "HTTP_PROXY",
    "ALL_PROXY",
    "LD_PRELOAD",
    "LD_LIBRARY_PATH",
    "LD_AUDIT",
    "PYTHONSTARTUP",
    "PYTHONPATH",
    "PYTHONHOME",
    "PYTHONINSPECT",
    "BASH_ENV",
    "ENV",
    "PERL5OPT",
    "PERL5LIB",
    "GIT_SSH_COMMAND",
    "GIT_EXEC_PATH",
];

pub(super) fn reject_line_breaks(value: &str) -> Result<(), String> {
    if value.chars().any(char::is_control) {
        return Err("builder values cannot contain control characters or newlines".to_owned());
    }
    Ok(())
}

pub(super) fn scalar(value: &str) -> Result<(), String> {
    reject_line_breaks(value)?;
    if value.contains(['"', '\'']) {
        return Err("quoted values cannot be represented losslessly; use raw mode".to_owned());
    }
    Ok(())
}

pub(super) fn token(value: &str) -> Result<String, String> {
    scalar(value)?;
    if value.is_empty() || value.chars().any(char::is_whitespace) {
        return Err("values must be non-empty tokens".to_owned());
    }
    Ok(value.to_owned())
}

pub(super) fn host(value: &str) -> Result<String, String> {
    let value = token(value)?;
    if value.contains("://") || value.contains('/') {
        return Err("domains must be bare host names".to_owned());
    }
    Ok(value)
}

pub(super) fn group(value: &str) -> Result<String, String> {
    group_value(value).map(str::to_owned)
}

pub(super) fn group_value(value: &str) -> Result<&str, String> {
    token(value)?;
    let (_, mode) = value.split_once(':').unwrap_or((value, "ro"));
    if value.starts_with(':') || !matches!(mode, "ro" | "rw") {
        return Err("groups use a non-empty name with optional :ro or :rw".to_owned());
    }
    Ok(value)
}

pub(super) fn parse_mount(value: &str) -> Result<(String, bool), String> {
    scalar(value)?;
    // Backend parse_volume_spec accepts spaces and identical target paths.
    let parts: Vec<_> = value.split(':').collect();
    let (path, rw) = match parts.as_slice() {
        [path] => (*path, false),
        [path, mode] if matches!(*mode, "ro" | "rw") => (*path, *mode == "rw"),
        [path, target] if path == target => (*path, false),
        [path, target, mode] if path == target && matches!(*mode, "ro" | "rw") => {
            (*path, *mode == "rw")
        }
        _ => return Err("mounts use path[:ro|:rw] or identical source and target".to_owned()),
    };
    if path.trim().is_empty() || path.trim() != path {
        return Err("mount paths must be non-empty without outer whitespace".to_owned());
    }
    Ok((path.to_owned(), rw))
}

pub(super) fn validate_env(key: &str, value: &str) -> Result<(), String> {
    token(key)?;
    if key.contains('=') {
        return Err("environment keys cannot contain '='".to_owned());
    }
    if RESERVED_ENV_KEYS.contains(&key) {
        return Err(format!("environment key {key} is reserved by Cordon"));
    }
    scalar(value)
}

pub(super) fn validate_command(command: &[String]) -> Result<(), String> {
    for argument in command {
        scalar(argument)?;
        if argument.is_empty() || argument.trim() != argument || argument.contains(',') {
            return Err(
                "backend CMD arrays cannot preserve empty, comma-containing, or outer-whitespace arguments; use raw mode".to_owned(),
            );
        }
    }
    Ok(())
}

/// Shell-like representation for the UI only, never used to parse raw CMD.
pub(super) fn command_line(command: &[String]) -> String {
    command
        .iter()
        .map(|argument| {
            format!(
                "\"{}\"",
                argument.replace('\\', "\\\\").replace('"', "\\\"")
            )
        })
        .collect::<Vec<_>>()
        .join(" ")
}
