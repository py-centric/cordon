//! Derived state helpers for the workbench.
use std::time::Duration;

use crate::api::Profile;
use crate::i18n::tr;

use crate::model::{BACKENDS, CONFIG_FORMATS, DISK_MODES, SandboxRecord};
use serde_json::Value;

use super::{CordonApp, Field, PanelTab};

impl CordonApp {
    pub(crate) fn select_options(&self, field: Field) -> Vec<String> {
        select_options_for(field, &self.profiles, &self.text(Field::VmBackend))
    }

    /// Translates a workbench key.
    pub(crate) fn t(&self, key: &'static str) -> &'static str {
        tr(self.locale, key)
    }

    /// Cycles light, dark, and high-contrast themes.
    pub(crate) fn cycle_theme(&mut self) {
        self.theme = self.theme.next();
    }

    /// Cycles EN, AF, and ZU locales.
    pub(crate) fn cycle_locale(&mut self) {
        self.locale = self.locale.next();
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
        Field::SimProfile => {
            if profiles.is_empty() {
                vec!["ai-agent".to_owned(), "untrusted-code".to_owned()]
            } else {
                profiles
                    .iter()
                    .map(|profile| profile.name.clone())
                    .collect()
            }
        }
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
mod tests {
    use super::*;
    use crate::i18n::Locale;
    use crate::theme::ThemePreset;

    fn record(name: &str, profile: &str, id: &str) -> SandboxRecord {
        SandboxRecord {
            id: id.to_owned(),
            name: name.to_owned(),
            profile: profile.to_owned(),
            workspace: ".".to_owned(),
            command: vec!["true".to_owned()],
            memory_limit_mb: None,
            cpu_quota_percent: None,
            pids_max: None,
            status: crate::model::SandboxStatus::Configured,
            config_content: None,
            config_format: None,
            microvm: None,
            last_error: None,
            created_at: String::new(),
            updated_at: String::new(),
        }
    }

    fn profile(name: &str) -> Profile {
        Profile {
            name: name.to_owned(),
            description: String::new(),
            filesystem_mode: None,
            network_mode: None,
            protect_git_dir: None,
        }
    }

    #[test]
    fn tabs_wrap_in_both_directions() {
        assert_eq!(tab_after(PanelTab::Plan, 1), PanelTab::Status);
        assert_eq!(tab_after(PanelTab::Plan, -1), PanelTab::Connection);
        assert_eq!(tab_after(PanelTab::Profiles, 1), PanelTab::Connection);
        assert_eq!(tab_after(PanelTab::Connection, 1), PanelTab::Plan);
    }

    #[test]
    fn polling_backoff_is_bounded() {
        assert_eq!(poll_delay_for(0), Duration::from_secs(5));
        assert_eq!(poll_delay_for(1), Duration::from_secs(10));
        assert_eq!(poll_delay_for(4), Duration::from_secs(60));
        assert_eq!(poll_delay_for(99), Duration::from_secs(60));
    }

    #[test]
    fn profile_and_backend_options_follow_inventory_and_capabilities() {
        assert_eq!(
            select_options_for(Field::Profile, &[], ""),
            vec![
                "ai-agent",
                "untrusted-code",
                "package-build",
                "network-audit",
                "airgapped"
            ]
        );
        assert_eq!(
            select_options_for(Field::Profile, &[profile("custom")], ""),
            vec!["custom"]
        );
        let backends = select_options_for(Field::VmBackend, &[], "");
        assert!(backends.contains(&"firecracker".to_owned()));
        assert!(!backends.contains(&"native-bwrap".to_owned()));
        let firecracker = select_options_for(Field::VmDisk, &[], "firecracker");
        assert!(!firecracker.contains(&"virtio-fs-live".to_owned()));
        let qemu = select_options_for(Field::VmDisk, &[], "qemu-microvm");
        assert!(!qemu.contains(&"snapshot-restore".to_owned()));
        let krun = select_options_for(Field::VmDisk, &[], "krun");
        assert_eq!(krun, vec!["virtio-fs-live"]);
        assert!(
            select_options_for(Field::ConfigFormat, &[], "").contains(&"cordonfile".to_owned())
        );
        assert_eq!(
            select_options_for(Field::SimMethod, &[], ""),
            vec!["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD"]
        );
        assert!(select_options_for(Field::Name, &[], "").is_empty());
    }

    #[test]
    fn theme_labels_are_localized() {
        assert_eq!(theme_label_for(ThemePreset::Light, Locale::En), "Light");
        assert_eq!(
            theme_label_for(ThemePreset::HighContrast, Locale::En),
            "High Contrast (7:1)"
        );
        assert!(!theme_label_for(ThemePreset::Dark, Locale::Af).is_empty());
    }

    #[test]
    fn search_matches_name_profile_and_id() {
        let records = vec![
            record("demo", "ai-agent", "id-1"),
            record("build", "package-build", "id-2"),
        ];
        assert_eq!(filter_sandboxes(&records, "").len(), 2);
        assert_eq!(filter_sandboxes(&records, "DEMO")[0].id, "id-1");
        assert_eq!(filter_sandboxes(&records, "package")[0].id, "id-2");
        assert_eq!(filter_sandboxes(&records, "id-1")[0].name, "demo");
        assert!(filter_sandboxes(&records, "missing").is_empty());
    }
}
