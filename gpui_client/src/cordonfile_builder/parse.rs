//! Projection of the backend grammar, not a shell or JSON parser.
//!
//! Evidence: `src/config/cordonfile.rs::apply_cordonfile_directive` and
//! `src/config/mod.rs::{parse_env_assignment,parse_string_array_literal}`.
//! Unsupported directives fail closed: loading never authorizes their deletion.

use super::*;

impl CordonfileDraft {
    /// Loads only representable directives. Keep the raw source on any error.
    pub fn parse(raw: &str) -> Result<Self, String> {
        let mut draft = Self::default();
        for (index, line) in raw.lines().enumerate() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let result = draft.parse_line(line);
            result.map_err(|error| format!("line {}: {error}; keep raw mode", index + 1))?;
        }
        draft.validate_entries()?;
        Ok(draft)
    }

    fn parse_line(&mut self, line: &str) -> Result<(), String> {
        let (directive, rest) = line
            .split_once(char::is_whitespace)
            .ok_or_else(|| "missing directive argument".to_owned())?;
        let rest = rest.trim();
        let value = unquote(rest);
        match directive.to_ascii_uppercase().as_str() {
            "FROM" | "PROFILE" => self.profile = value.to_owned(),
            "NAME" => self.name = value.to_owned(),
            "WORKDIR" => self.workspace = value.to_owned(),
            "MOUNT" => {
                let (path, read_write) = parse_mount(value)?;
                self.mounts.push(MountEntry { path, read_write });
            }
            "VOLUME_RO" | "VOLUME_RW" => self.mounts.push(MountEntry {
                path: value.to_owned(),
                read_write: directive.eq_ignore_ascii_case("VOLUME_RW"),
            }),
            "ENV" => {
                let (key, value) = rest
                    .split_once('=')
                    .ok_or_else(|| "environment entries use KEY=value".to_owned())?;
                let key = key.trim();
                let value = unquote(value.trim());
                validate_env(key, value)?;
                // Backend stores ENV in a map: later assignments replace earlier ones.
                self.env.retain(|entry| entry.key != key);
                self.env.push(EnvEntry {
                    key: key.to_owned(),
                    value: value.to_owned(),
                });
            }
            "CMD" => {
                self.cmd = if rest.starts_with('[') {
                    let inner = rest
                        .strip_prefix('[')
                        .and_then(|value| value.strip_suffix(']'))
                        .unwrap_or(rest);
                    inner
                        .split(',')
                        .map(|part| unquote(part.trim()).trim())
                        .filter(|part| !part.is_empty())
                        .map(str::to_owned)
                        .collect()
                } else {
                    // Backend raw CMD uses whitespace, not shell quote semantics.
                    rest.split_whitespace().map(str::to_owned).collect()
                };
            }
            "MASK" | "MASK_BIN" => append_items(&mut self.mask_bins, rest),
            "MASK_DIR" => append_items(&mut self.mask_dirs, rest),
            "ALLOW_BIN" | "EXPOSE_BIN" => append_items(&mut self.allow_bins, rest),
            "ALLOW_GROUP" | "COMMAND_GROUP" => append_items(&mut self.allow_groups, rest),
            "MOUNT_GROUP" | "DIR_GROUP" => append_items(&mut self.mount_groups, rest),
            "ALLOW_DOMAIN" => append_items(&mut self.allow_domains, rest),
            "DENY_DOMAIN" => append_items(&mut self.deny_domains, rest),
            _ => return Err(format!("unsupported builder directive '{directive}'")),
        }
        Ok(())
    }
}

fn unquote(value: &str) -> &str {
    value.trim_matches('"').trim_matches('\'')
}

fn append_items(target: &mut Vec<String>, rest: &str) {
    target.extend(
        rest.split_whitespace()
            .map(unquote)
            .filter(|value| !value.is_empty())
            .map(str::to_owned),
    );
}
