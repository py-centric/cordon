//! Persisted workbench customization.
//!
//! Settings are intentionally small and non-secret. They live in the user's
//! config directory, or at `CORDON_GPUI_CONFIG` when an operator needs an
//! isolated profile.

use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::i18n::Locale;
use crate::theme::ThemePreset;

/// Vertical density for toolbars and panels.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum Density {
    /// Tight spacing for small displays.
    Compact,
    /// Default spacing.
    #[default]
    Comfortable,
    /// Generous spacing for large displays.
    Spacious,
}

impl Density {
    /// Next density in the cycle.
    #[must_use]
    pub const fn next(self) -> Self {
        match self {
            Self::Compact => Self::Comfortable,
            Self::Comfortable => Self::Spacious,
            Self::Spacious => Self::Compact,
        }
    }

    /// Outer padding in logical pixels.
    #[must_use]
    pub const fn padding(self) -> f32 {
        match self {
            Self::Compact => 6.0,
            Self::Comfortable => 12.0,
            Self::Spacious => 18.0,
        }
    }

    /// Inter-panel gap in logical pixels.
    #[must_use]
    pub const fn gap(self) -> f32 {
        match self {
            Self::Compact => 4.0,
            Self::Comfortable => 8.0,
            Self::Spacious => 12.0,
        }
    }
}

/// Draggable pane fractions.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct PaneRatios {
    /// Sandbox list fraction of the work area.
    pub list: f32,
    /// Monitoring panel fraction of the work area.
    pub monitor: f32,
}

impl Default for PaneRatios {
    fn default() -> Self {
        Self {
            list: 0.22,
            monitor: 0.30,
        }
    }
}

impl PaneRatios {
    /// Minimum list fraction.
    pub const MIN_LIST: f32 = 0.12;
    /// Maximum list fraction.
    pub const MAX_LIST: f32 = 0.40;
    /// Minimum monitor fraction.
    pub const MIN_MONITOR: f32 = 0.18;
    /// Maximum monitor fraction.
    pub const MAX_MONITOR: f32 = 0.50;

    /// Returns ratios constrained to the supported range.
    #[must_use]
    pub fn normalized(self) -> Self {
        Self {
            list: self.list.clamp(Self::MIN_LIST, Self::MAX_LIST),
            monitor: self.monitor.clamp(Self::MIN_MONITOR, Self::MAX_MONITOR),
        }
    }
}

/// Persisted workbench settings.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct WorkbenchSettings {
    /// Color theme.
    pub theme: ThemePreset,
    /// Interface locale.
    pub locale: Locale,
    /// Base font size in logical pixels.
    pub font_size: f32,
    /// Toolbar and panel density.
    pub density: Density,
    /// Spaces inserted for a tab in multiline editors.
    pub tab_size: u8,
    /// Show a line-number gutter for multiline editors.
    pub show_line_numbers: bool,
    /// Soft-wrap long editor lines.
    pub soft_wrap: bool,
    /// Draggable pane fractions.
    pub panes: PaneRatios,
}

impl Default for WorkbenchSettings {
    fn default() -> Self {
        Self {
            theme: ThemePreset::Dark,
            locale: Locale::En,
            font_size: 14.0,
            density: Density::Comfortable,
            tab_size: 2,
            show_line_numbers: true,
            soft_wrap: true,
            panes: PaneRatios::default(),
        }
    }
}

impl WorkbenchSettings {
    /// Clamps values that may have been edited by hand.
    #[must_use]
    pub fn normalized(mut self) -> Self {
        self.font_size = self.font_size.clamp(10.0, 24.0);
        self.tab_size = self.tab_size.clamp(1, 8);
        self.panes = self.panes.normalized();
        self
    }

    /// Loads settings, falling back to defaults for a missing or malformed file.
    #[must_use]
    pub fn load(path: &Path) -> Self {
        std::fs::read_to_string(path)
            .ok()
            .and_then(|raw| serde_json::from_str::<Self>(&raw).ok())
            .map_or_else(Self::default, Self::normalized)
    }

    /// Saves settings atomically.
    pub fn save(&self, path: &Path) -> Result<(), String> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)
                .map_err(|error| format!("create settings directory: {error}"))?;
        }
        let body = serde_json::to_string_pretty(&self.clone().normalized())
            .map_err(|error| format!("encode settings: {error}"))?;
        let temporary = path.with_extension("json.tmp");
        std::fs::write(&temporary, body).map_err(|error| format!("write settings: {error}"))?;
        std::fs::rename(&temporary, path).map_err(|error| format!("replace settings: {error}"))
    }

    /// Resolves the default settings path.
    #[must_use]
    pub fn config_path() -> PathBuf {
        if let Ok(path) = std::env::var("CORDON_GPUI_CONFIG") {
            return PathBuf::from(path);
        }
        if let Ok(config) = std::env::var("XDG_CONFIG_HOME") {
            return PathBuf::from(config).join("cordon").join("gpui.json");
        }
        if let Ok(home) = std::env::var("HOME") {
            return PathBuf::from(home)
                .join(".config")
                .join("cordon")
                .join("gpui.json");
        }
        PathBuf::from(".cordon-gpui.json")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_are_bounded_and_roundtrip() {
        let settings = WorkbenchSettings {
            font_size: 200.0,
            tab_size: 99,
            panes: PaneRatios {
                list: 0.01,
                monitor: 0.99,
            },
            ..WorkbenchSettings::default()
        }
        .normalized();
        assert_eq!(settings.font_size, 24.0);
        assert_eq!(settings.tab_size, 8);
        assert_eq!(settings.panes.list, PaneRatios::MIN_LIST);
        assert_eq!(settings.panes.monitor, PaneRatios::MAX_MONITOR);

        let encoded = serde_json::to_string(&settings).unwrap_or_default();
        let decoded: WorkbenchSettings = serde_json::from_str(&encoded).unwrap_or_default();
        assert_eq!(decoded, settings);
    }

    fn unique_root(label: &str) -> PathBuf {
        std::env::temp_dir().join(format!(
            "cordon-gpui-{label}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |duration| duration.as_nanos())
        ))
    }

    #[test]
    fn malformed_files_fall_back_to_defaults() -> std::io::Result<()> {
        let root = unique_root("settings");
        std::fs::create_dir_all(&root)?;
        let path = root.join("gpui.json");
        std::fs::write(&path, "{ not json")?;
        assert_eq!(WorkbenchSettings::load(&path), WorkbenchSettings::default());
        std::fs::remove_dir_all(root)?;
        Ok(())
    }

    #[test]
    fn save_creates_parent_directories() -> std::io::Result<()> {
        let root = unique_root("save");
        let path = root.join("nested").join("gpui.json");
        let settings = WorkbenchSettings {
            theme: ThemePreset::Light,
            locale: Locale::Af,
            ..WorkbenchSettings::default()
        };
        settings.save(&path).map_err(std::io::Error::other)?;
        assert_eq!(WorkbenchSettings::load(&path), settings);
        std::fs::remove_dir_all(root)?;
        Ok(())
    }
}
