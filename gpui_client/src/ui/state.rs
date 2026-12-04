//! Derived state helpers for the workbench.
use crate::i18n::tr;

use crate::model::{BACKENDS, CONFIG_FORMATS, DISK_MODES, SandboxRecord};

use super::{CordonApp, Field};

impl CordonApp {
    pub(crate) fn select_options(&self, field: Field) -> Vec<String> {
        match field {
            Field::Profile => {
                if self.profiles.is_empty() {
                    vec![
                        "ai-agent".to_owned(),
                        "untrusted-code".to_owned(),
                        "package-build".to_owned(),
                        "network-audit".to_owned(),
                        "airgapped".to_owned(),
                    ]
                } else {
                    self.profiles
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
            Field::VmDisk => {
                let backend = self.text(Field::VmBackend);
                DISK_MODES
                    .iter()
                    .filter(|mode| {
                        (backend != "firecracker" || **mode != "virtio-fs-live")
                            && (backend != "qemu-microvm" || **mode != "snapshot-restore")
                            && (backend != "krun" || **mode == "virtio-fs-live")
                    })
                    .map(|mode| (*mode).to_owned())
                    .collect()
            }
            Field::ConfigFormat => CONFIG_FORMATS
                .iter()
                .map(|format| (*format).to_owned())
                .collect(),
            Field::SimProfile => {
                if self.profiles.is_empty() {
                    vec!["ai-agent".to_owned(), "untrusted-code".to_owned()]
                } else {
                    self.profiles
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

    /// Localized theme label.
    pub(crate) fn theme_label(&self) -> &'static str {
        match self.theme {
            crate::theme::ThemePreset::Light => self.t("theme.light"),
            crate::theme::ThemePreset::Dark => self.t("theme.dark"),
            crate::theme::ThemePreset::HighContrast => self.t("theme.high_contrast"),
        }
    }

    pub(crate) fn filtered_sandboxes(&self) -> Vec<SandboxRecord> {
        let query = self.search.text().trim().to_lowercase();
        self.sandboxes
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
}
