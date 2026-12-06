//! Structured Cordonfile draft used by the workbench builder.
//!
//! The builder is intentionally a client-side projection of the directives the
//! control plane already accepts. The raw Cordonfile remains the source of truth
//! until the operator explicitly applies a generated draft.

use crate::form::parse_command_line;

/// Directive selected in the builder.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BuilderDirective {
    /// Read-only or read-write host mount.
    Mount,
    /// Masked executable.
    Mask,
    /// Masked directory.
    MaskDir,
    /// Environment variable.
    Env,
    /// Allowed domain.
    AllowDomain,
    /// Denied domain.
    DenyDomain,
    /// Allowed binary.
    AllowBin,
    /// Allowed command group.
    AllowGroup,
    /// Mounted directory group.
    MountGroup,
    /// Command override.
    Cmd,
}

impl BuilderDirective {
    /// All directives in display order.
    pub const ALL: [Self; 10] = [
        Self::Mount,
        Self::Mask,
        Self::MaskDir,
        Self::Env,
        Self::AllowDomain,
        Self::DenyDomain,
        Self::AllowBin,
        Self::AllowGroup,
        Self::MountGroup,
        Self::Cmd,
    ];

    /// Translation key.
    pub const fn key(self) -> &'static str {
        match self {
            Self::Mount => "builder.mount",
            Self::Mask => "builder.mask",
            Self::MaskDir => "builder.mask_dir",
            Self::Env => "builder.env",
            Self::AllowDomain => "builder.allow_domain",
            Self::DenyDomain => "builder.deny_domain",
            Self::AllowBin => "builder.allow_bin",
            Self::AllowGroup => "builder.allow_group",
            Self::MountGroup => "builder.mount_group",
            Self::Cmd => "builder.cmd",
        }
    }

    /// Placeholder for the add field.
    pub const fn placeholder(self) -> &'static str {
        match self {
            Self::Mount => "/path:ro",
            Self::Mask => "rm",
            Self::MaskDir => "/home/user/.ssh",
            Self::Env => "KEY=value",
            Self::AllowDomain => "api.openai.com",
            Self::DenyDomain => "telemetry.example.com",
            Self::AllowBin => "rg",
            Self::AllowGroup => "search-tools",
            Self::MountGroup => "xdg-config:ro",
            Self::Cmd => "/bin/bash --norc",
        }
    }
}

/// Host mount entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MountEntry {
    /// Host path.
    pub path: String,
    /// Read-write when true, read-only otherwise.
    pub read_write: bool,
}

/// Environment entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EnvEntry {
    /// Variable name.
    pub key: String,
    /// Variable value.
    pub value: String,
}

/// Structured Cordonfile draft.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CordonfileDraft {
    /// Base profile.
    pub profile: String,
    /// Environment name.
    pub name: String,
    /// Working directory.
    pub workspace: String,
    /// Mounts.
    pub mounts: Vec<MountEntry>,
    /// Masked binaries.
    pub mask_bins: Vec<String>,
    /// Masked directories.
    pub mask_dirs: Vec<String>,
    /// Environment variables.
    pub env: Vec<EnvEntry>,
    /// Allowed domains.
    pub allow_domains: Vec<String>,
    /// Denied domains.
    pub deny_domains: Vec<String>,
    /// Allowed binaries.
    pub allow_bins: Vec<String>,
    /// Allowed command groups.
    pub allow_groups: Vec<String>,
    /// Mounted directory groups.
    pub mount_groups: Vec<String>,
    /// Command override.
    pub cmd: Vec<String>,
}

impl CordonfileDraft {
    /// Adds one directive value after validation.
    pub fn push(&mut self, directive: BuilderDirective, input: &str) -> Result<(), String> {
        let input = input.trim();
        if input.is_empty() {
            return Err("value is required".to_owned());
        }
        reject_line_breaks(input)?;
        match directive {
            BuilderDirective::Mount => {
                let (path, read_write) = parse_mount(input)?;
                self.mounts.push(MountEntry { path, read_write });
            }
            BuilderDirective::Mask => self.mask_bins.push(token(input)?),
            BuilderDirective::MaskDir => self.mask_dirs.push(token(input)?),
            BuilderDirective::Env => {
                let (key, value) = input
                    .split_once('=')
                    .ok_or_else(|| "environment entries use KEY=value".to_owned())?;
                let key = key.trim();
                if key.is_empty()
                    || key.chars().any(|character| {
                        character.is_whitespace() || matches!(character, '=' | '"' | '\'')
                    })
                {
                    return Err("environment keys must be non-empty tokens".to_owned());
                }
                reject_quotes(value)?;
                self.env.push(EnvEntry {
                    key: key.to_owned(),
                    value: value.to_owned(),
                });
            }
            BuilderDirective::AllowDomain => self.allow_domains.push(host(input)?),
            BuilderDirective::DenyDomain => self.deny_domains.push(host(input)?),
            BuilderDirective::AllowBin => self.allow_bins.push(token(input)?),
            BuilderDirective::AllowGroup => self.allow_groups.push(token(input)?),
            BuilderDirective::MountGroup => self.mount_groups.push(group(input)?),
            BuilderDirective::Cmd => {
                let command = parse_command_line(input)?;
                for argument in &command {
                    if argument.contains(['"', ',', '\n', '\r']) {
                        return Err(
                            "command arguments cannot contain quotes, commas, or newlines"
                                .to_owned(),
                        );
                    }
                }
                self.cmd = command;
            }
        }
        Ok(())
    }

    /// Removes one entry from a directive list.
    pub fn remove(&mut self, directive: BuilderDirective, index: usize) {
        match directive {
            BuilderDirective::Mount => remove_at(&mut self.mounts, index),
            BuilderDirective::Mask => remove_at(&mut self.mask_bins, index),
            BuilderDirective::MaskDir => remove_at(&mut self.mask_dirs, index),
            BuilderDirective::Env => remove_at(&mut self.env, index),
            BuilderDirective::AllowDomain => remove_at(&mut self.allow_domains, index),
            BuilderDirective::DenyDomain => remove_at(&mut self.deny_domains, index),
            BuilderDirective::AllowBin => remove_at(&mut self.allow_bins, index),
            BuilderDirective::AllowGroup => remove_at(&mut self.allow_groups, index),
            BuilderDirective::MountGroup => remove_at(&mut self.mount_groups, index),
            BuilderDirective::Cmd => {
                if index == 0 {
                    self.cmd.clear();
                }
            }
        }
    }

    /// Returns the display values for one directive.
    #[must_use]
    pub fn values(&self, directive: BuilderDirective) -> Vec<String> {
        match directive {
            BuilderDirective::Mount => self
                .mounts
                .iter()
                .map(|mount| {
                    format!(
                        "{}:{}",
                        mount.path,
                        if mount.read_write { "rw" } else { "ro" }
                    )
                })
                .collect(),
            BuilderDirective::Mask => self.mask_bins.clone(),
            BuilderDirective::MaskDir => self.mask_dirs.clone(),
            BuilderDirective::Env => self
                .env
                .iter()
                .map(|entry| format!("{}={}", entry.key, entry.value))
                .collect(),
            BuilderDirective::AllowDomain => self.allow_domains.clone(),
            BuilderDirective::DenyDomain => self.deny_domains.clone(),
            BuilderDirective::AllowBin => self.allow_bins.clone(),
            BuilderDirective::AllowGroup => self.allow_groups.clone(),
            BuilderDirective::MountGroup => self.mount_groups.clone(),
            BuilderDirective::Cmd => {
                if self.cmd.is_empty() {
                    Vec::new()
                } else {
                    vec![self.cmd.join(" ")]
                }
            }
        }
    }

    /// Validates the draft before rendering.
    pub fn validate(&self) -> Result<(), String> {
        if self.profile.trim().is_empty() {
            return Err("a base profile is required".to_owned());
        }
        if self.workspace.trim().is_empty() {
            return Err("a working directory is required".to_owned());
        }
        for domain in self.allow_domains.iter().chain(&self.deny_domains) {
            host(domain)?;
        }
        for group in &self.mount_groups {
            group_value(group)?;
        }
        Ok(())
    }

    /// Renders a canonical Cordonfile.
    #[must_use]
    pub fn render(&self) -> String {
        let mut lines = Vec::new();
        lines.push(format!("FROM {}", self.profile.trim()));
        if !self.name.trim().is_empty() {
            lines.push(format!("NAME \"{}\"", self.name.trim()));
        }
        lines.push(format!("WORKDIR \"{}\"", self.workspace.trim()));
        for group in &self.allow_groups {
            lines.push(format!("ALLOW_GROUP \"{group}\""));
        }
        for binary in &self.allow_bins {
            lines.push(format!("ALLOW_BIN \"{binary}\""));
        }
        for group in &self.mount_groups {
            lines.push(format!("MOUNT_GROUP \"{group}\""));
        }
        for mount in &self.mounts {
            lines.push(format!(
                "MOUNT \"{}:{}\"",
                mount.path,
                if mount.read_write { "rw" } else { "ro" }
            ));
        }
        for binary in &self.mask_bins {
            lines.push(format!("MASK \"{binary}\""));
        }
        for directory in &self.mask_dirs {
            lines.push(format!("MASK_DIR \"{directory}\""));
        }
        for domain in &self.allow_domains {
            lines.push(format!("ALLOW_DOMAIN \"{domain}\""));
        }
        for domain in &self.deny_domains {
            lines.push(format!("DENY_DOMAIN \"{domain}\""));
        }
        for entry in &self.env {
            lines.push(format!("ENV {}=\"{}\"", entry.key, entry.value));
        }
        if !self.cmd.is_empty() {
            lines.push(format!(
                "CMD [{}]",
                self.cmd
                    .iter()
                    .map(|argument| format!("\"{argument}\""))
                    .collect::<Vec<_>>()
                    .join(", ")
            ));
        }
        lines.join("\n")
    }
}

mod parse;

fn remove_at<T>(list: &mut Vec<T>, index: usize) {
    if index < list.len() {
        list.remove(index);
    }
}

fn reject_line_breaks(value: &str) -> Result<(), String> {
    if value.contains(['\n', '\r']) {
        return Err("values cannot contain newlines".to_owned());
    }
    Ok(())
}

fn reject_quotes(value: &str) -> Result<(), String> {
    if value.contains('"') {
        return Err("values cannot contain double quotes".to_owned());
    }
    Ok(())
}

fn token(value: &str) -> Result<String, String> {
    reject_quotes(value)?;
    if value.chars().any(char::is_whitespace) {
        return Err("values cannot contain whitespace".to_owned());
    }
    Ok(value.to_owned())
}

fn host(value: &str) -> Result<String, String> {
    let value = token(value)?;
    if value.contains("://") || value.contains('/') {
        return Err("domains must be bare host names".to_owned());
    }
    Ok(value)
}

fn group(value: &str) -> Result<String, String> {
    let value = group_value(value)?;
    Ok(value.to_owned())
}

fn group_value(value: &str) -> Result<&str, String> {
    let (name, mode) = value
        .split_once(':')
        .map_or((value, "ro"), |(name, mode)| (name, mode));
    if name.is_empty() || name.chars().any(char::is_whitespace) {
        return Err("group names must be non-empty tokens".to_owned());
    }
    if !matches!(mode, "ro" | "rw") {
        return Err("group modes must be ro or rw".to_owned());
    }
    Ok(value)
}

fn parse_mount(value: &str) -> Result<(String, bool), String> {
    let (path, mode) = value
        .rsplit_once(':')
        .filter(|(_, mode)| matches!(*mode, "ro" | "rw"))
        .map_or((value, "ro"), |(path, mode)| (path, mode));
    if path.is_empty() || path.chars().any(char::is_whitespace) {
        return Err("mount paths must be non-empty tokens".to_owned());
    }
    if path.contains(':') {
        return Err("mount paths cannot contain ':'".to_owned());
    }
    Ok((path.to_owned(), mode == "rw"))
}

#[cfg(test)]
#[path = "cordonfile_builder_tests.rs"]
mod tests;
