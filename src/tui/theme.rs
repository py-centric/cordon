//! Semantic colour themes for the interactive Ratatui TUI.
//!
//! Themes are selected in this order: `--theme`, `CORDON_THEME`, a user palette at
//! `$XDG_CONFIG_HOME/cordon/theme.toml` (or `~/.config/cordon/theme.toml`), then `dark`.
//! `NO_COLOR` and `TERM=dumb` force the monochrome profile.

use std::path::{Path, PathBuf};

use ratatui::style::Color;

/// Semantic colours shared by every TUI renderer and launch message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TuiTheme {
    /// Human-readable profile name.
    pub name: String,
    /// Default text colour.
    pub foreground: Color,
    /// Secondary text and hints.
    pub muted: Color,
    /// Inactive pane borders.
    pub border: Color,
    /// Focused pane borders and primary accents.
    pub focus: Color,
    /// Selected list row.
    pub selection: Color,
    /// Allowed / healthy state.
    pub allow: Color,
    /// Blocked / denied state.
    pub block: Color,
    /// Warning and pending state.
    pub warning: Color,
    /// Direct host-network risk state.
    pub direct_risk: Color,
}

impl Default for TuiTheme {
    fn default() -> Self {
        Self::named("dark")
    }
}

impl TuiTheme {
    /// Returns a built-in theme by name, or `None` for an unknown name.
    #[must_use]
    pub fn from_builtin(name: &str) -> Option<Self> {
        let normalized = name.trim().to_ascii_lowercase();
        let theme = match normalized.as_str() {
            "dark" | "default" => Self::named("dark"),
            "light" => Self::named("light"),
            "high-contrast" | "high_contrast" | "contrast" => Self::named("high-contrast"),
            "monochrome" | "mono" | "none" | "no-color" | "no_color" => Self::named("monochrome"),
            "terminal" | "terminal-default" | "terminal_default" => Self::named("terminal"),
            "nord" => Self::named("nord"),
            "solarized-dark" | "solarized_dark" => Self::named("solarized-dark"),
            "solarized-light" | "solarized_light" => Self::named("solarized-light"),
            "dracula" => Self::named("dracula"),
            "gruvbox-dark" | "gruvbox_dark" => Self::named("gruvbox-dark"),
            "gruvbox-light" | "gruvbox_light" => Self::named("gruvbox-light"),
            _ => return None,
        };
        Some(theme)
    }

    /// Returns a built-in theme by canonical name, falling back to `dark`.
    #[must_use]
    pub fn named(name: &str) -> Self {
        match name {
            "dark" => Self::palette(
                name,
                Color::Rgb(220, 223, 228),
                Color::Rgb(140, 146, 156),
                Color::Rgb(70, 76, 86),
                Color::Rgb(97, 175, 239),
                Color::Rgb(97, 175, 239),
                Color::Rgb(152, 195, 121),
                Color::Rgb(224, 108, 117),
                Color::Rgb(229, 192, 123),
                Color::Rgb(209, 154, 102),
            ),
            "light" => Self::palette(
                name,
                Color::Rgb(32, 32, 32),
                Color::Rgb(96, 96, 96),
                Color::Rgb(180, 180, 180),
                Color::Rgb(0, 92, 197),
                Color::Rgb(0, 92, 197),
                Color::Rgb(0, 120, 70),
                Color::Rgb(180, 0, 0),
                Color::Rgb(150, 90, 0),
                Color::Rgb(170, 0, 0),
            ),
            "high-contrast" => Self::palette(
                name,
                Color::Rgb(255, 255, 255),
                Color::Rgb(200, 200, 200),
                Color::Rgb(255, 255, 255),
                Color::Rgb(255, 255, 0),
                Color::Rgb(0, 255, 255),
                Color::Rgb(0, 255, 0),
                Color::Rgb(255, 0, 0),
                Color::Rgb(255, 255, 0),
                Color::Rgb(255, 128, 0),
            ),
            "monochrome" | "terminal" => Self::palette(
                name,
                Color::Reset,
                Color::Reset,
                Color::Reset,
                Color::Reset,
                Color::Reset,
                Color::Reset,
                Color::Reset,
                Color::Reset,
                Color::Reset,
            ),
            "nord" => Self::palette(
                name,
                Color::Rgb(216, 222, 233),
                Color::Rgb(129, 161, 193),
                Color::Rgb(76, 86, 106),
                Color::Rgb(136, 192, 208),
                Color::Rgb(136, 192, 208),
                Color::Rgb(163, 190, 140),
                Color::Rgb(191, 97, 106),
                Color::Rgb(235, 203, 139),
                Color::Rgb(208, 135, 112),
            ),
            "solarized-dark" => Self::palette(
                name,
                Color::Rgb(131, 148, 150),
                Color::Rgb(88, 110, 117),
                Color::Rgb(7, 54, 66),
                Color::Rgb(38, 139, 210),
                Color::Rgb(38, 139, 210),
                Color::Rgb(133, 153, 0),
                Color::Rgb(220, 50, 47),
                Color::Rgb(181, 137, 0),
                Color::Rgb(203, 75, 22),
            ),
            "solarized-light" => Self::palette(
                name,
                Color::Rgb(88, 110, 117),
                Color::Rgb(147, 161, 161),
                Color::Rgb(238, 232, 213),
                Color::Rgb(38, 139, 210),
                Color::Rgb(38, 139, 210),
                Color::Rgb(133, 153, 0),
                Color::Rgb(220, 50, 47),
                Color::Rgb(181, 137, 0),
                Color::Rgb(203, 75, 22),
            ),
            "dracula" => Self::palette(
                name,
                Color::Rgb(248, 248, 242),
                Color::Rgb(98, 114, 164),
                Color::Rgb(68, 71, 90),
                Color::Rgb(189, 147, 249),
                Color::Rgb(189, 147, 249),
                Color::Rgb(80, 250, 123),
                Color::Rgb(255, 85, 85),
                Color::Rgb(241, 250, 140),
                Color::Rgb(255, 184, 108),
            ),
            "gruvbox-dark" => Self::palette(
                name,
                Color::Rgb(235, 219, 178),
                Color::Rgb(168, 153, 132),
                Color::Rgb(60, 56, 54),
                Color::Rgb(131, 165, 152),
                Color::Rgb(131, 165, 152),
                Color::Rgb(184, 187, 38),
                Color::Rgb(251, 73, 52),
                Color::Rgb(250, 189, 47),
                Color::Rgb(254, 128, 25),
            ),
            "gruvbox-light" => Self::palette(
                name,
                Color::Rgb(60, 56, 54),
                Color::Rgb(124, 111, 100),
                Color::Rgb(213, 196, 161),
                Color::Rgb(7, 102, 120),
                Color::Rgb(7, 102, 120),
                Color::Rgb(121, 116, 14),
                Color::Rgb(157, 0, 6),
                Color::Rgb(181, 118, 20),
                Color::Rgb(175, 58, 3),
            ),
            _ => Self::palette(
                "dark",
                Color::Rgb(220, 223, 228),
                Color::Rgb(140, 146, 156),
                Color::Rgb(70, 76, 86),
                Color::Rgb(97, 175, 239),
                Color::Rgb(97, 175, 239),
                Color::Rgb(152, 195, 121),
                Color::Rgb(224, 108, 117),
                Color::Rgb(229, 192, 123),
                Color::Rgb(209, 154, 102),
            ),
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn palette(
        name: &str,
        foreground: Color,
        muted: Color,
        border: Color,
        focus: Color,
        selection: Color,
        allow: Color,
        block: Color,
        warning: Color,
        direct_risk: Color,
    ) -> Self {
        Self {
            name: name.to_owned(),
            foreground,
            muted,
            border,
            focus,
            selection,
            allow,
            block,
            warning,
            direct_risk,
        }
    }

    /// Resolves the effective theme from CLI, environment, user config and terminal capability.
    #[must_use]
    pub fn resolve(cli_theme: Option<&str>) -> Self {
        if no_color_requested() {
            return Self::named("monochrome");
        }
        if let Some(theme) = cli_theme
            && let Some(resolved) = Self::from_builtin(theme)
        {
            return resolved;
        }
        if let Ok(theme) = std::env::var("CORDON_THEME")
            && let Some(resolved) = Self::from_builtin(&theme)
        {
            return resolved;
        }
        if let Some(path) = user_theme_path()
            && let Ok(theme) = load_custom_theme(&path)
        {
            return theme;
        }
        Self::named("dark")
    }
}

/// Returns `true` when the terminal or environment requests no colour output.
#[must_use]
pub fn no_color_requested() -> bool {
    std::env::var_os("NO_COLOR").is_some()
        || std::env::var("TERM").is_ok_and(|term| term.eq_ignore_ascii_case("dumb"))
}

fn user_theme_path() -> Option<PathBuf> {
    if let Ok(xdg) = std::env::var("XDG_CONFIG_HOME")
        && !xdg.trim().is_empty()
    {
        return Some(Path::new(&xdg).join("cordon/theme.toml"));
    }
    std::env::var("HOME")
        .ok()
        .map(|home| Path::new(&home).join(".config/cordon/theme.toml"))
}

/// Loads a custom semantic palette from a small TOML file.
///
/// Supported keys are `name`, `foreground`, `muted`, `border`, `focus`, `selection`,
/// `allow`, `block`, `warning` and `direct_risk`. Colours accept `#RRGGBB`, ANSI names
/// (`red`, `bright_blue`), `ansi:<index>` and `default`.
pub fn load_custom_theme(path: &Path) -> Result<TuiTheme, String> {
    let content = std::fs::read_to_string(path)
        .map_err(|err| format!("cannot read theme '{}': {err}", path.display()))?;
    let mut theme = TuiTheme::named("dark");
    theme.name = path.display().to_string();
    for (line_number, raw) in content.lines().enumerate() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let line = line.split(" #").next().unwrap_or(line).trim();
        let Some((key, value)) = line.split_once('=') else {
            return Err(format!("line {}: expected key = value", line_number + 1));
        };
        let key = key.trim();
        let value = value.trim().trim_matches('"').trim_matches('\'');
        if key == "name" {
            value.clone_into(&mut theme.name);
            continue;
        }
        let color = parse_color(value)
            .ok_or_else(|| format!("line {}: invalid colour '{value}'", line_number + 1))?;
        match key {
            "foreground" => theme.foreground = color,
            "muted" => theme.muted = color,
            "border" => theme.border = color,
            "focus" => theme.focus = color,
            "selection" => theme.selection = color,
            "allow" => theme.allow = color,
            "block" => theme.block = color,
            "warning" => theme.warning = color,
            "direct_risk" => theme.direct_risk = color,
            other => return Err(format!("line {}: unknown key '{other}'", line_number + 1)),
        }
    }
    Ok(theme)
}

fn parse_color(value: &str) -> Option<Color> {
    let lower = value.trim().to_ascii_lowercase();
    if lower == "default" || lower == "reset" {
        return Some(Color::Reset);
    }
    if let Some(hex) = lower.strip_prefix('#')
        && hex.len() == 6
    {
        let red = u8::from_str_radix(&hex[0..2], 16).ok()?;
        let green = u8::from_str_radix(&hex[2..4], 16).ok()?;
        let blue = u8::from_str_radix(&hex[4..6], 16).ok()?;
        return Some(Color::Rgb(red, green, blue));
    }
    if let Some(index) = lower.strip_prefix("ansi:") {
        return index.parse::<u8>().ok().map(Color::Indexed);
    }
    let color = match lower.as_str() {
        "black" => Color::Black,
        "red" => Color::Red,
        "green" => Color::Green,
        "yellow" => Color::Yellow,
        "blue" => Color::Blue,
        "magenta" => Color::Magenta,
        "cyan" => Color::Cyan,
        "gray" | "grey" | "white" => Color::Gray,
        "darkgray" | "dark_gray" | "darkgrey" | "dark_grey" => Color::DarkGray,
        "lightred" | "light_red" | "bright_red" => Color::LightRed,
        "lightgreen" | "light_green" | "bright_green" => Color::LightGreen,
        "lightyellow" | "light_yellow" => Color::LightYellow,
        "lightblue" | "light_blue" | "bright_blue" => Color::LightBlue,
        "lightmagenta" | "light_magenta" => Color::LightMagenta,
        "lightcyan" | "light_cyan" => Color::LightCyan,
        "bright_white" => Color::White,
        _ => return None,
    };
    Some(color)
}

#[cfg(test)]
mod tests;
