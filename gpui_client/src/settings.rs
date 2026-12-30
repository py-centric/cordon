//! Persisted workbench customization.
//!
//! Settings are intentionally small and non-secret. They live in the user's
//! config directory, or at `CORDON_GPUI_CONFIG` when an operator needs an
//! isolated profile.

use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::i18n::Locale;
use crate::theme::ThemePreset;

mod persistence;
#[cfg(test)]
mod tests;

/// The supported settings schema. Missing versions migrate from legacy files.
pub const SETTINGS_VERSION: u32 = 1;

/// Pane selected on narrow viewports.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum ActivePane {
    /// Sandbox inventory.
    List,
    /// Configuration form.
    #[default]
    Form,
    /// Monitoring and settings.
    Monitor,
}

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
    /// Always reserve this fraction for the configuration form.
    pub const MIN_FORM: f32 = 0.35;

    /// Returns ratios constrained to the supported range.
    #[must_use]
    pub fn normalized(self) -> Self {
        let defaults = Self::default();
        let mut list = finite_or(self.list, defaults.list).clamp(Self::MIN_LIST, Self::MAX_LIST);
        let mut monitor =
            finite_or(self.monitor, defaults.monitor).clamp(Self::MIN_MONITOR, Self::MAX_MONITOR);
        let excess = list + monitor - (1.0 - Self::MIN_FORM);
        if excess > 0.0 {
            let available = list - Self::MIN_LIST + monitor - Self::MIN_MONITOR;
            list -= excess * (list - Self::MIN_LIST) / available;
            monitor -= excess * (monitor - Self::MIN_MONITOR) / available;
        }
        Self { list, monitor }
    }
}

fn finite_or(value: f32, fallback: f32) -> f32 {
    if value.is_finite() { value } else { fallback }
}

/// Persisted workbench settings.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct WorkbenchSettings {
    /// Version of the persisted schema.
    pub version: u32,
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
    /// Hide the inventory pane on wide displays.
    pub list_collapsed: bool,
    /// Hide monitoring on wide displays.
    pub monitor_collapsed: bool,
    /// Visible pane on narrow displays.
    pub active_pane: ActivePane,
}

impl Default for WorkbenchSettings {
    fn default() -> Self {
        Self {
            version: SETTINGS_VERSION,
            theme: ThemePreset::Dark,
            locale: Locale::En,
            font_size: 14.0,
            density: Density::Comfortable,
            tab_size: 2,
            show_line_numbers: true,
            soft_wrap: true,
            panes: PaneRatios::default(),
            list_collapsed: false,
            monitor_collapsed: false,
            active_pane: ActivePane::Form,
        }
    }
}

impl WorkbenchSettings {
    /// Clamps values that may have been edited by hand.
    #[must_use]
    pub fn normalized(mut self) -> Self {
        self.font_size = finite_or(self.font_size, 14.0).clamp(10.0, 24.0);
        self.tab_size = self.tab_size.clamp(1, 8);
        self.panes = self.panes.normalized();
        self
    }

    /// Loads settings, falling back to defaults for a missing or malformed file.
    #[must_use]
    pub fn load(path: &Path) -> Self {
        persistence::load(path).unwrap_or_default()
    }

    /// Saves settings atomically.
    pub fn save(&self, path: &Path) -> Result<(), String> {
        persistence::save(self, path).map_err(|error| format!("save settings: {error}"))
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
