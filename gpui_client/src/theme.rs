//! Constitutional light, dark, and high-contrast palettes for the workbench.

use gpui::{Rgba, rgb, rgba};
use serde::{Deserialize, Serialize};

/// Theme preset shared with the Flutter companion UI.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum ThemePreset {
    /// Light palette.
    Light,
    /// Dark palette.
    #[default]
    Dark,
    /// WCAG AAA high-contrast palette.
    HighContrast,
}

impl ThemePreset {
    /// Cycles to the next preset.
    #[must_use]
    pub const fn next(self) -> Self {
        match self {
            Self::Light => Self::Dark,
            Self::Dark => Self::HighContrast,
            Self::HighContrast => Self::Light,
        }
    }
}

/// Resolved colors used by every GPUI view.
#[derive(Debug, Clone, Copy)]
pub struct Palette {
    /// Window background.
    pub background: Rgba,
    /// Card and panel background.
    pub container: Rgba,
    /// Selected row or active field.
    pub selected: Rgba,
    /// Primary text.
    pub text: Rgba,
    /// Secondary text.
    pub disabled: Rgba,
    /// Primary action.
    pub accent: Rgba,
    /// Error and destructive action.
    pub danger: Rgba,
    /// Success.
    pub success: Rgba,
    /// Warning.
    pub warning: Rgba,
    /// Borders and separators.
    pub border: Rgba,
    /// Modal overlay.
    pub overlay: Rgba,
}

impl Palette {
    /// Resolves a preset.
    #[must_use]
    pub fn for_preset(preset: ThemePreset) -> Self {
        match preset {
            ThemePreset::Light => Self {
                background: rgb(0xF8FAFC),
                container: rgb(0xFFFFFF),
                selected: rgb(0xDBEAFE),
                text: rgb(0x0F172A),
                disabled: rgb(0x475569),
                accent: rgb(0x2563EB),
                danger: rgb(0xB91C1C),
                success: rgb(0x166534),
                warning: rgb(0x92400E),
                border: rgb(0xCBD5E1),
                overlay: rgba(0x0F172A99),
            },
            ThemePreset::Dark => Self {
                background: rgb(0x0B1220),
                container: rgb(0x111827),
                selected: rgb(0x172554),
                text: rgb(0xE5E7EB),
                disabled: rgb(0x94A3B8),
                accent: rgb(0x60A5FA),
                danger: rgb(0xF87171),
                success: rgb(0x4ADE80),
                warning: rgb(0xFBBF24),
                border: rgb(0x334155),
                overlay: rgba(0x000000AA),
            },
            ThemePreset::HighContrast => Self {
                background: rgb(0x000000),
                container: rgb(0x000000),
                selected: rgb(0x000000),
                text: rgb(0xFFFFFF),
                disabled: rgb(0xFFFF00),
                accent: rgb(0xFFFF00),
                danger: rgb(0xFF6666),
                success: rgb(0x66FF66),
                warning: rgb(0xFFFF66),
                border: rgb(0xFFFF00),
                overlay: rgba(0x000000CC),
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn presets_cycle_and_high_contrast_stays_aaa() {
        assert_eq!(ThemePreset::Light.next(), ThemePreset::Dark);
        assert_eq!(ThemePreset::Dark.next(), ThemePreset::HighContrast);
        assert_eq!(ThemePreset::HighContrast.next(), ThemePreset::Light);
        let high = Palette::for_preset(ThemePreset::HighContrast);
        assert_eq!(high.background, rgb(0x000000));
        assert_eq!(high.text, rgb(0xFFFFFF));
        assert_eq!(high.accent, rgb(0xFFFF00));
        assert_eq!(high.danger, rgb(0xFF6666));
        assert_eq!(high.success, rgb(0x66FF66));
        assert_eq!(high.warning, rgb(0xFFFF66));
        assert_eq!(high.border, rgb(0xFFFF00));
        assert_eq!(high.overlay, rgba(0x000000CC));
        let light = Palette::for_preset(ThemePreset::Light);
        assert_eq!(light.background, rgb(0xF8FAFC));
        assert_eq!(light.container, rgb(0xFFFFFF));
        assert_eq!(light.selected, rgb(0xDBEAFE));
        assert_eq!(light.disabled, rgb(0x475569));
        let dark = Palette::for_preset(ThemePreset::Dark);
        assert_eq!(dark.background, rgb(0x0B1220));
        assert_eq!(dark.container, rgb(0x111827));
        assert_eq!(dark.selected, rgb(0x172554));
        assert_eq!(dark.disabled, rgb(0x94A3B8));
    }

    #[test]
    fn semantic_text_meets_contrast_on_every_surface() {
        let luminance = |color: Rgba| {
            let channel = |v: f32| {
                if v <= 0.04045 {
                    v / 12.92
                } else {
                    ((v + 0.055) / 1.055).powf(2.4)
                }
            };
            0.2126 * channel(color.color.red)
                + 0.7152 * channel(color.color.green)
                + 0.0722 * channel(color.color.blue)
        };
        for preset in [
            ThemePreset::Light,
            ThemePreset::Dark,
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
                    let a = luminance(text);
                    let b = luminance(surface);
                    assert!(
                        (a.max(b) + 0.05) / (a.min(b) + 0.05) >= minimum,
                        "{preset:?}: {text:?} on {surface:?}"
                    );
                }
            }
        }
    }

    #[test]
    fn palettes_stay_aligned_with_shared_design_tokens() {
        let tokens: serde_json::Value =
            serde_json::from_str(include_str!("../../tokens/design-tokens.json"))
                .unwrap_or_else(|e| panic!("design tokens: {e}"));
        let value = |path: &[&str]| {
            path.iter()
                .try_fold(&tokens, |node, key| node.get(*key))
                .and_then(|node| node.get("$value"))
                .and_then(serde_json::Value::as_str)
                .unwrap_or_default()
                .to_uppercase()
        };
        assert_eq!(value(&["color", "brand", "seed"]), "#2563EB");
        assert_eq!(value(&["color", "highContrast", "scaffold"]), "#000000");
        assert_eq!(value(&["color", "highContrast", "primary"]), "#FFFF00");
        assert_eq!(value(&["color", "highContrast", "onPrimary"]), "#000000");
        assert_eq!(value(&["color", "highContrast", "surface"]), "#000000");
        assert_eq!(value(&["color", "highContrast", "onSurface"]), "#FFFFFF");
    }
}
