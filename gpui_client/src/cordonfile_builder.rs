//! Structured Cordonfile draft used by the workbench builder.
//!
//! The builder is intentionally a client-side projection of the directives the
//! control plane already accepts. The raw Cordonfile remains the source of truth
//! until the operator explicitly applies a generated draft.

use crate::form::parse_command_line;
use validation::*;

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
        reject_line_breaks(input)?;
        let input = input.trim();
        if input.is_empty() {
            return Err("value is required".to_owned());
        }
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
                validate_env(key, value)?;
                self.env.retain(|entry| entry.key != key);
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
                validate_command(&command)?;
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
                    vec![command_line(&self.cmd)]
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
        self.validate_entries()
    }

    /// Validates all fields, including values assigned directly by the UI.
    fn validate_entries(&self) -> Result<(), String> {
        token(&self.profile)?;
        scalar(&self.name)?;
        scalar(&self.workspace)?;
        if self.name.trim() != self.name || self.workspace.trim() != self.workspace {
            return Err("metadata cannot contain outer whitespace; use raw mode".to_owned());
        }
        for mount in &self.mounts {
            if mount.path.contains(':') {
                return Err("structured mount paths cannot contain ':'".to_owned());
            }
            parse_mount(&mount.path)?;
        }
        for value in self
            .mask_bins
            .iter()
            .chain(&self.mask_dirs)
            .chain(&self.allow_bins)
            .chain(&self.allow_groups)
        {
            token(value)?;
        }
        let mut keys = std::collections::HashSet::new();
        for entry in &self.env {
            validate_env(&entry.key, &entry.value)?;
            if !keys.insert(&entry.key) {
                return Err(
                    "duplicate environment keys must be resolved before generation".to_owned(),
                );
            }
        }
        for domain in self.allow_domains.iter().chain(&self.deny_domains) {
            host(domain)?;
        }
        for group in &self.mount_groups {
            group_value(group)?;
        }
        validate_command(&self.cmd)
    }

    /// Generates only a fully validated draft; raw preview rendering is not apply.
    pub fn render_checked(&self) -> Result<String, String> {
        self.validate()?;
        Ok(self.render())
    }

    /// Renders a canonical Cordonfile.
    #[must_use]
    pub fn render(&self) -> String {
        let mut lines = Vec::new();
        lines.push(format!("FROM {}", self.profile.trim()));
        if !self.name.trim().is_empty() {
            lines.push(format!("NAME \"{}\"", self.name));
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
mod validation;

fn remove_at<T>(list: &mut Vec<T>, index: usize) {
    if index < list.len() {
        list.remove(index);
    }
}

#[cfg(test)]
#[path = "cordonfile_builder_tests.rs"]
mod tests;
