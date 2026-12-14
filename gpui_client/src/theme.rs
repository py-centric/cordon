//! Canonical operator console themes backed by the shared design tokens.

use serde::{Deserialize, Serialize};

/// Theme preset shared with the web console and companion UI.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum ThemePreset {
    /// Light palette.
    Light,
    /// Dark palette.
    #[default]
    Dark,
    /// Warm paper palette.
    WarmPaper,
    /// WCAG AAA high-contrast palette.
    HighContrast,
}

impl ThemePreset {
    /// Cycles through all four presets in console navigation order.
    #[must_use]
    pub const fn next(self) -> Self {
        match self {
            Self::Light => Self::Dark,
            Self::Dark => Self::WarmPaper,
            Self::WarmPaper => Self::HighContrast,
            Self::HighContrast => Self::Light,
        }
    }
}

/// Resolved semantic colors used by every GPUI view.
#[derive(Debug, Clone, Copy)]
pub struct Palette {
    /// Window background.
    pub background: gpui::Rgba,
    /// Card and panel background.
    pub container: gpui::Rgba,
    /// Selected row or active field.
    pub selected: gpui::Rgba,
    /// Primary text.
    pub text: gpui::Rgba,
    /// Secondary text.
    pub disabled: gpui::Rgba,
    /// Primary action.
    pub accent: gpui::Rgba,
    /// Foreground assigned to primary actions by the shared tokens.
    pub accent_fg: gpui::Rgba,
    /// Error and destructive action.
    pub danger: gpui::Rgba,
    /// Success.
    pub success: gpui::Rgba,
    /// Warning.
    pub warning: gpui::Rgba,
    /// Borders and separators.
    pub border: gpui::Rgba,
    /// Modal overlay.
    pub overlay: gpui::Rgba,
}

impl Palette {
    /// Resolves one of the four canonical design-token palettes.
    #[must_use]
    pub fn for_preset(preset: ThemePreset) -> Self {
        match preset {
            ThemePreset::Light => Self {
                background: gpui::rgb(0xF8FAFC),
                container: gpui::rgb(0xFFFFFF),
                selected: gpui::rgb(0xDBEAFE),
                text: gpui::rgb(0x0F172A),
                disabled: gpui::rgb(0x475569),
                accent: gpui::rgb(0x2563EB),
                accent_fg: gpui::rgb(0xFFFFFF),
                danger: gpui::rgb(0xB91C1C),
                success: gpui::rgb(0x166534),
                warning: gpui::rgb(0x92400E),
                border: gpui::rgb(0xD8D4E8),
                overlay: gpui::rgba(0x0B0F19AA),
            },
            ThemePreset::Dark => Self {
                background: gpui::rgb(0x0B0F19),
                container: gpui::rgb(0x111827),
                selected: gpui::rgb(0x1E1B4B),
                text: gpui::rgb(0xF3F4F6),
                disabled: gpui::rgb(0xA1A8B8),
                accent: gpui::rgb(0x60A5FA),
                accent_fg: gpui::rgb(0xFFFFFF),
                danger: gpui::rgb(0xF87171),
                success: gpui::rgb(0x4ADE80),
                warning: gpui::rgb(0xFBBF24),
                border: gpui::rgb(0x2D3748),
                overlay: gpui::rgba(0x000000BB),
            },
            ThemePreset::WarmPaper => Self {
                background: gpui::rgb(0xF5EEE1),
                container: gpui::rgb(0xFFFAF0),
                selected: gpui::rgb(0xF8E1CC),
                text: gpui::rgb(0x342A23),
                disabled: gpui::rgb(0x665749),
                accent: gpui::rgb(0x824224),
                accent_fg: gpui::rgb(0xFFFFFF),
                danger: gpui::rgb(0x8F2340),
                success: gpui::rgb(0x07694F),
                warning: gpui::rgb(0x7A4A12),
                border: gpui::rgb(0xE4D7BF),
                overlay: gpui::rgba(0x342A23AA),
            },
            ThemePreset::HighContrast => Self {
                background: gpui::rgb(0x000000),
                container: gpui::rgb(0x000000),
                selected: gpui::rgb(0x000000),
                text: gpui::rgb(0xFFFFFF),
                disabled: gpui::rgb(0xFFFF00),
                accent: gpui::rgb(0xFFFF00),
                accent_fg: gpui::rgb(0x000000),
                danger: gpui::rgb(0xFF6666),
                success: gpui::rgb(0x66FF66),
                warning: gpui::rgb(0xFFFF66),
                border: gpui::rgb(0xFFFF00),
                overlay: gpui::rgba(0x000000CC),
            },
        }
    }

    /// Returns an accessible foreground for filled primary actions.
    ///
    /// The dark token uses a light-blue primary with a white nominal foreground.
    /// Its dark surface token provides readable text while retaining that primary.
    #[must_use]
    pub fn on_accent(self) -> gpui::Rgba {
        if self.accent == gpui::rgb(0x60A5FA) {
            self.background
        } else {
            self.accent_fg
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn preset_cycle_covers_all_four_themes() {
        let mut preset = ThemePreset::Light;
        let mut seen = Vec::new();
        for _ in 0..4 {
            seen.push(preset);
            preset = preset.next();
        }
        assert_eq!(
            seen,
            vec![
                ThemePreset::Light,
                ThemePreset::Dark,
                ThemePreset::WarmPaper,
                ThemePreset::HighContrast,
            ]
        );
        assert_eq!(preset, ThemePreset::Light);
    }

    #[test]
    fn palettes_match_every_shared_design_token() {
        let tokens: serde_json::Value =
            serde_json::from_str(include_str!("../../tokens/design-tokens.json"))
                .unwrap_or_else(|error| panic!("design tokens: {error}"));
        for (preset, prefix) in [
            (ThemePreset::Light, "light"),
            (ThemePreset::Dark, "dark"),
            (ThemePreset::WarmPaper, "warmPaper"),
            (ThemePreset::HighContrast, "highContrast"),
        ] {
            let palette = Palette::for_preset(preset);
            for (name, actual) in [
                ("surface", palette.background),
                ("container", palette.container),
                ("selected", palette.selected),
                ("onSurface", palette.text),
                ("muted", palette.disabled),
                ("primary", palette.accent),
                ("onPrimary", palette.accent_fg),
                ("error", palette.danger),
                ("success", palette.success),
                ("warning", palette.warning),
                ("outline", palette.border),
            ] {
                let expected = tokens
                    .get("color")
                    .and_then(|value| value.get(prefix))
                    .and_then(|value| value.get(name))
                    .and_then(|value| value.get("$value"))
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or_else(|| panic!("missing {prefix}.{name}"));
                assert_eq!(
                    hex(actual),
                    expected.to_ascii_uppercase(),
                    "{prefix}.{name}"
                );
            }
        }
    }

    #[test]
    fn semantic_text_and_actions_keep_accessible_contrast() {
        for preset in [
            ThemePreset::Light,
            ThemePreset::Dark,
            ThemePreset::WarmPaper,
            ThemePreset::HighContrast,
        ] {
            let palette = Palette::for_preset(preset);
            let minimum = if preset == ThemePreset::HighContrast {
                7.0
            } else {
                4.5
            };
            for text in [
                palette.text,
                palette.disabled,
                palette.danger,
                palette.success,
                palette.warning,
            ] {
                for surface in [palette.background, palette.container, palette.selected] {
                    assert!(
                        contrast_ratio(text, surface) >= minimum,
                        "{preset:?}: {text:?} on {surface:?}"
                    );
                }
            }
            assert!(contrast_ratio(palette.accent, palette.background) >= minimum);
            assert!(contrast_ratio(palette.on_accent(), palette.accent) >= 4.5);
        }
    }

    fn hex(color: gpui::Rgba) -> String {
        let channel = |value: f32| (value * 255.0).round() as u8;
        format!(
            "#{:02X}{:02X}{:02X}",
            channel(color.r),
            channel(color.g),
            channel(color.b)
        )
    }

    fn luminance(color: gpui::Rgba) -> f32 {
        let channel = |value: f32| {
            if value <= 0.04045 {
                value / 12.92
            } else {
                ((value + 0.055) / 1.055).powf(2.4)
            }
        };
        0.2126 * channel(color.r) + 0.7152 * channel(color.g) + 0.0722 * channel(color.b)
    }

    fn contrast_ratio(left: gpui::Rgba, right: gpui::Rgba) -> f32 {
        let left = luminance(left);
        let right = luminance(right);
        (left.max(right) + 0.05) / (left.min(right) + 0.05)
    }
}
