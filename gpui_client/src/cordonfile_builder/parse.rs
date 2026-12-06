//! Cordonfile parser for the structured builder.

use super::*;

impl CordonfileDraft {
    /// Parses the supported directives from an existing Cordonfile.
    pub fn parse(raw: &str) -> Result<Self, String> {
        let mut draft = Self::default();
        for (index, line) in raw.lines().enumerate() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let (directive, value) = line
                .split_once(char::is_whitespace)
                .map_or((line, ""), |(directive, value)| (directive, value.trim()));
            let value = value.trim_matches('"');
            match directive {
                "FROM" => draft.profile = value.to_owned(),
                "NAME" => draft.name = value.to_owned(),
                "WORKDIR" => draft.workspace = value.to_owned(),
                "MOUNT" => {
                    let (path, read_write) = parse_mount(value)
                        .map_err(|error| format!("line {}: {error}", index + 1))?;
                    draft.mounts.push(MountEntry { path, read_write });
                }
                "MASK" => draft.mask_bins.push(value.to_owned()),
                "MASK_DIR" => draft.mask_dirs.push(value.to_owned()),
                "ENV" => {
                    if let Some((key, value)) = value.split_once('=') {
                        draft.env.push(EnvEntry {
                            key: key.to_owned(),
                            value: value.trim_matches('"').to_owned(),
                        });
                    }
                }
                "ALLOW_DOMAIN" => draft.allow_domains.push(value.to_owned()),
                "DENY_DOMAIN" => draft.deny_domains.push(value.to_owned()),
                "ALLOW_BIN" => draft.allow_bins.push(value.to_owned()),
                "ALLOW_GROUP" => draft.allow_groups.push(value.to_owned()),
                "MOUNT_GROUP" => draft.mount_groups.push(value.to_owned()),
                "CMD" => {
                    let inner = value.trim_start_matches('[').trim_end_matches(']');
                    draft.cmd = inner
                        .split(',')
                        .map(|argument| argument.trim().trim_matches('"').to_owned())
                        .filter(|argument| !argument.is_empty())
                        .collect();
                }
                _ => {}
            }
        }
        Ok(draft)
    }
}
