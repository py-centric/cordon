//! Derived state helpers for the workbench.
use std::time::Duration;

use crate::api::{Job, Profile};
use crate::i18n::{Locale, tr};
use crate::model::{BACKENDS, CONFIG_FORMATS, DISK_MODES, SandboxRecord};
use crate::settings::Density;
use crate::theme::ThemePreset;
use serde_json::Value;

use super::{CordonApp, Field, PanelTab};

impl CordonApp {
    pub(crate) fn select_options(&self, field: Field) -> Vec<String> {
        select_options_for(field, &self.profiles, &self.text(Field::VmBackend))
    }

    /// Returns the explicitly selected simulator profile from loaded inventory.
    pub(crate) fn selected_simulator_profile(&self) -> Option<&Profile> {
        let selected = self.text(Field::SimProfile);
        self.profiles
            .iter()
            .find(|profile| profile.name == selected)
    }

    /// Translates a workbench key.
    pub(crate) fn t(&self, key: &'static str) -> &'static str {
        tr(self.locale, key)
    }

    /// Cycles light, dark, and high-contrast themes.
    pub(crate) fn cycle_theme(&mut self) {
        self.theme = self.theme.next();
        self.persist_settings();
    }

    /// Selects a theme and persists it.
    pub(crate) fn set_theme(&mut self, theme: ThemePreset) {
        self.theme = theme;
        self.persist_settings();
    }

    /// Cycles EN, AF, and ZU locales.
    pub(crate) fn cycle_locale(&mut self) {
        self.locale = self.locale.next();
        self.persist_settings();
    }

    /// Selects a locale and persists it.
    pub(crate) fn set_locale(&mut self, locale: Locale) {
        self.locale = locale;
        self.persist_settings();
    }

    /// Cycles compact, comfortable, and spacious density.
    pub(crate) fn cycle_density(&mut self) {
        self.settings.density = self.settings.density.next();
        self.persist_settings();
    }

    /// Selects density and persists it.
    pub(crate) fn set_density(&mut self, density: Density) {
        self.settings.density = density;
        self.persist_settings();
    }

    /// Changes the base font size within supported bounds.
    pub(crate) fn adjust_font_size(&mut self, delta: f32) {
        self.settings.font_size = (self.settings.font_size + delta).clamp(10.0, 24.0);
        self.persist_settings();
    }

    /// Changes the multiline tab width within supported bounds.
    pub(crate) fn adjust_tab_size(&mut self, delta: i8) {
        let next = i16::from(self.settings.tab_size) + i16::from(delta);
        self.settings.tab_size = u8::try_from(next.clamp(1, 8)).unwrap_or(2);
        self.persist_settings();
    }

    /// Toggles the editor line-number gutter.
    pub(crate) fn toggle_line_numbers(&mut self) {
        self.settings.show_line_numbers = !self.settings.show_line_numbers;
        self.persist_settings();
    }

    /// Toggles soft wrapping in multiline editors.
    pub(crate) fn toggle_soft_wrap(&mut self) {
        self.settings.soft_wrap = !self.settings.soft_wrap;
        self.persist_settings();
    }

    /// Resets pane ratios to their defaults.
    pub(crate) fn reset_panes(&mut self) {
        self.settings.panes = crate::settings::PaneRatios::default();
        self.persist_settings();
    }

    /// Cycles the monitoring tabs.
    pub(crate) fn cycle_tab(&mut self, delta: isize) {
        self.tab = tab_after(self.tab, delta);
    }

    /// Backoff for the polling loop after consecutive refresh failures.
    pub(crate) fn poll_delay(&self) -> Duration {
        poll_delay_for(self.poll_failures)
    }

    /// Redacted support report suitable for copying into an issue.
    pub(crate) fn diagnostics(&self) -> String {
        format!(
            "Cordon GPUI {}\nAPI base: {}\nAuthentication: {}\nServer version: {}\nHealth: {}\nReadiness: {}\nSelected sandbox: {}\nActive tab: {}\nPoll failures: {}\nLast refresh: {}s ago\nLast error: {}",
            env!("CARGO_PKG_VERSION"),
            self.api.base(),
            if self.api.has_token() {
                "bearer token"
            } else {
                "none"
            },
            status_field(&self.health, "version"),
            status_field(&self.health, "status"),
            status_field(&self.readiness, "status"),
            self.selected_id.as_deref().unwrap_or("none"),
            self.tab.key(),
            self.poll_failures,
            self.last_refresh.elapsed().as_secs(),
            self.error.as_deref().unwrap_or("none"),
        )
    }

    /// Localized theme label.
    pub(crate) fn theme_label(&self) -> &'static str {
        theme_label_for(self.theme, self.locale)
    }

    pub(crate) fn filtered_sandboxes(&self) -> Vec<SandboxRecord> {
        filter_sandboxes(&self.sandboxes, self.search.text())
    }

    pub(crate) fn filtered_jobs(&self) -> Vec<Job> {
        let query = self.text(Field::JobSearch).trim().to_lowercase();
        let mut jobs = self
            .jobs
            .iter()
            .filter(|job| !self.job_running_only || job.status == crate::api::JobStatus::Running)
            .filter(|job| {
                query.is_empty()
                    || job.job_id.to_lowercase().contains(&query)
                    || job.sandbox_id.to_lowercase().contains(&query)
                    || job.status.label().contains(&query)
                    || job.command.join(" ").to_lowercase().contains(&query)
            })
            .cloned()
            .collect::<Vec<_>>();
        jobs.sort_by(|left, right| right.started_at.cmp(&left.started_at));
        jobs
    }

    pub(crate) fn filtered_events(&self) -> Vec<Value> {
        let query = self.text(Field::EventSearch).trim().to_lowercase();
        self.events
            .iter()
            .filter(|event| {
                let field = |key: &str| {
                    event
                        .get(key)
                        .and_then(Value::as_str)
                        .unwrap_or_default()
                        .to_lowercase()
                };
                (query.is_empty()
                    || field("subject").contains(&query)
                    || field("profile").contains(&query)
                    || field("severity").contains(&query)
                    || field("verdict").contains(&query)
                    || field("event_id").contains(&query)
                    || event
                        .get("details")
                        .is_some_and(|details| details.to_string().to_lowercase().contains(&query)))
                    && self
                        .event_severity
                        .as_ref()
                        .is_none_or(|severity| field("severity") == severity.to_lowercase())
                    && self
                        .event_verdict
                        .as_ref()
                        .is_none_or(|verdict| field("verdict") == verdict.to_lowercase())
                    && self
                        .event_profile
                        .as_ref()
                        .is_none_or(|profile| field("profile") == profile.to_lowercase())
            })
            .cloned()
            .collect()
    }

    pub(crate) fn filtered_logs(&self) -> Vec<String> {
        let query = self.text(Field::LogSearch).trim().to_lowercase();
        self.logs
            .iter()
            .filter(|line| query.is_empty() || line.to_lowercase().contains(&query))
            .cloned()
            .collect()
    }

    pub(crate) fn events_jsonl(&self) -> String {
        self.filtered_events()
            .iter()
            .filter_map(|event| serde_json::to_string(event).ok())
            .collect::<Vec<_>>()
            .join("\n")
    }

    pub(crate) fn logs_text(&self) -> String {
        self.filtered_logs().join("\n")
    }

    pub(crate) fn policy_profile_options(&self) -> Vec<String> {
        if self.profiles.is_empty() {
            vec!["ai-agent".to_owned(), "untrusted-code".to_owned()]
        } else {
            self.profiles
                .iter()
                .map(|profile| profile.name.clone())
                .collect()
        }
    }

    pub(crate) fn restore_ready(&self, name: &str) -> Result<(), String> {
        if !self.snapshots.iter().any(|snapshot| snapshot.name == name) {
            return Err(format!(
                "snapshot '{name}' is not present on the control plane"
            ));
        }
        if self.text(Field::VmKernel).trim().is_empty() {
            return Err("restore requires a kernel image for the selected sandbox".to_owned());
        }
        if self.text(Field::VmBackend) != "firecracker" {
            return Err("snapshot restore requires the firecracker backend".to_owned());
        }
        Ok(())
    }
}

pub(crate) fn profile_label(name: &str) -> &str {
    match name {
        "ai-agent" => "AI coding agent",
        "untrusted-code" => "Untrusted code",
        "package-build" => "Package build",
        "network-audit" => "Network audit",
        "gui-desktop" => "Desktop app",
        "airgapped" => "Airgapped",
        other => other,
    }
}

pub(crate) fn filesystem_label(mode: Option<&str>) -> &'static str {
    match mode {
        Some("workspace_rw") => "Read and write",
        Some("workspace_ro") => "Read only",
        Some("strict_ro") => "Strictly read only",
        _ => "Unavailable",
    }
}

pub(crate) fn network_label(mode: Option<&str>) -> &'static str {
    match mode {
        Some("none") => "No network",
        Some("inspected") => "Inspected",
        Some("allowlist_only") => "Allowlist only",
        Some("direct") => "Direct",
        _ => "Unavailable",
    }
}

pub(crate) fn verdict_label(verdict: &str) -> &'static str {
    match verdict {
        "ALLOW" => "Allowed",
        "BLOCK" => "Blocked",
        "AUDIT" => "Review",
        _ => "Unavailable",
    }
}

pub(crate) fn verdict_explanation(rule: &str) -> String {
    match rule {
        "NETWORK_MODE_NONE" => {
            "This profile disables outbound network access completely.".to_owned()
        }
        "DOH_RESOLVER_BLOCK" => {
            "DNS-over-HTTPS is blocked so the resolver cannot be bypassed.".to_owned()
        }
        "ALLOWLIST_MISS" => "The destination is not on this profile's domain allowlist.".to_owned(),
        "DEFAULT_ALLOW" => "No blocking rule matched this destination and method.".to_owned(),
        _ if rule.starts_with("DENY_DOMAIN:") => {
            "The destination matches a denied domain in this profile.".to_owned()
        }
        _ if rule.starts_with("SECRET_") => {
            "The request body looks like a credential leak and was blocked.".to_owned()
        }
        _ => "A policy rule matched this request.".to_owned(),
    }
}

fn select_options_for(field: Field, profiles: &[Profile], backend: &str) -> Vec<String> {
    match field {
        Field::Profile => {
            if profiles.is_empty() {
                vec![
                    "ai-agent".to_owned(),
                    "untrusted-code".to_owned(),
                    "package-build".to_owned(),
                    "network-audit".to_owned(),
                    "airgapped".to_owned(),
                ]
            } else {
                profiles
                    .iter()
                    .map(|profile| profile.name.clone())
                    .collect()
            }
        }
        Field::VmBackend => BACKENDS
            .iter()
            .filter(|backend| **backend != "native-bwrap")
            .map(|backend| (*backend).to_owned())
            .collect(),
        Field::VmDisk => DISK_MODES
            .iter()
            .filter(|mode| {
                (backend != "firecracker" || **mode != "virtio-fs-live")
                    && (backend != "qemu-microvm" || **mode != "snapshot-restore")
                    && (backend != "krun" || **mode == "virtio-fs-live")
            })
            .map(|mode| (*mode).to_owned())
            .collect(),
        Field::ConfigFormat => CONFIG_FORMATS
            .iter()
            .map(|format| (*format).to_owned())
            .collect(),
        Field::SimProfile => profiles
            .iter()
            .map(|profile| profile.name.clone())
            .collect(),
        Field::SimMethod => ["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD"]
            .iter()
            .map(|method| (*method).to_owned())
            .collect(),
        _ => Vec::new(),
    }
}

fn theme_label_for(theme: crate::theme::ThemePreset, locale: crate::i18n::Locale) -> &'static str {
    match theme {
        crate::theme::ThemePreset::Light => tr(locale, "theme.light"),
        crate::theme::ThemePreset::Dark => tr(locale, "theme.dark"),
        crate::theme::ThemePreset::WarmPaper => tr(locale, "theme.warm_paper"),
        crate::theme::ThemePreset::HighContrast => tr(locale, "theme.high_contrast"),
    }
}

fn filter_sandboxes(sandboxes: &[SandboxRecord], search: &str) -> Vec<SandboxRecord> {
    let query = search.trim().to_lowercase();
    sandboxes
        .iter()
        .filter(|record| {
            query.is_empty()
                || record.name.to_lowercase().contains(&query)
                || record.profile.to_lowercase().contains(&query)
                || record.id.to_lowercase().contains(&query)
        })
        .cloned()
        .collect()
}

fn status_field(value: &Option<Value>, key: &str) -> String {
    value
        .as_ref()
        .and_then(|value| value.get(key))
        .and_then(Value::as_str)
        .unwrap_or("unknown")
        .to_owned()
}

fn tab_after(current: PanelTab, delta: isize) -> PanelTab {
    let tabs = PanelTab::ALL;
    let index = tabs.iter().position(|tab| *tab == current).unwrap_or(0) as isize;
    let next = (index + delta).rem_euclid(tabs.len() as isize) as usize;
    tabs[next]
}

fn poll_delay_for(failures: u32) -> Duration {
    let factor = 1_u64 << failures.min(4);
    Duration::from_secs((5 * factor).min(60))
}

#[cfg(test)]
#[path = "state_tests.rs"]
mod tests;
