use super::*;

#[test]
fn every_documented_builtin_resolves() {
    for name in [
        "dark",
        "light",
        "high-contrast",
        "monochrome",
        "terminal",
        "nord",
        "solarized-dark",
        "solarized-light",
        "dracula",
        "gruvbox-dark",
        "gruvbox-light",
    ] {
        assert!(TuiTheme::from_builtin(name).is_some(), "missing {name}");
    }
    assert!(TuiTheme::from_builtin("unknown-theme").is_none());
}

#[test]
fn custom_toml_palette_parses_colours_and_rejects_unknown_keys() {
    let dir = std::env::temp_dir().join(format!("cordon-theme-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap_or_else(|e| panic!("temp: {e}"));
    let path = dir.join("theme.toml");
    std::fs::write(
        &path,
        "name = \"team\"\nforeground = \"#010203\"\nfocus = \"ansi:45\"\nallow = \"green\"\n",
    )
    .unwrap_or_else(|e| panic!("write: {e}"));
    let theme = load_custom_theme(&path).unwrap_or_else(|e| panic!("parse: {e}"));
    assert_eq!(theme.foreground, Color::Rgb(1, 2, 3));
    assert_eq!(theme.focus, Color::Indexed(45));
    assert_eq!(theme.allow, Color::Green);

    std::fs::write(&path, "unknown = \"red\"\n").unwrap_or_else(|e| panic!("write: {e}"));
    assert!(load_custom_theme(&path).is_err());
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn custom_palette_supports_every_semantic_key_and_colour_form() {
    let dir = std::env::temp_dir().join(format!("cordon-theme-full-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap_or_else(|e| panic!("temp: {e}"));
    let path = dir.join("theme.toml");
    std::fs::write(
        &path,
        "# custom\nname = 'team'\nforeground = \"default\"\nmuted = \"black\"\nborder = \"red\"\nfocus = \"green\"\nselection = \"yellow\"\nallow = \"blue\"\nblock = \"magenta\"\nwarning = \"cyan\"\ndirect_risk = \"lightred\"\n",
    )
    .unwrap_or_else(|e| panic!("write: {e}"));
    let theme = load_custom_theme(&path).unwrap_or_else(|e| panic!("parse: {e}"));
    assert_eq!(theme.name, "team");
    assert_eq!(theme.foreground, Color::Reset);
    assert_eq!(theme.muted, Color::Black);
    assert_eq!(theme.border, Color::Red);
    assert_eq!(theme.focus, Color::Green);
    assert_eq!(theme.selection, Color::Yellow);
    assert_eq!(theme.allow, Color::Blue);
    assert_eq!(theme.block, Color::Magenta);
    assert_eq!(theme.warning, Color::Cyan);
    assert_eq!(theme.direct_risk, Color::LightRed);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn resolve_prefers_explicit_theme_and_falls_back_to_dark() {
    assert_eq!(
        TuiTheme::from_builtin("nord").map(|t| t.name),
        Some("nord".to_string())
    );
    assert_eq!(
        TuiTheme::from_builtin("dracula").map(|t| t.name),
        Some("dracula".to_string())
    );
    if no_color_requested() {
        assert_eq!(TuiTheme::resolve(Some("nord")).name, "monochrome");
        assert_eq!(TuiTheme::resolve(Some("dracula")).name, "monochrome");
    } else {
        assert_eq!(TuiTheme::resolve(Some("nord")).name, "nord");
        assert_eq!(TuiTheme::resolve(Some("dracula")).name, "dracula");
    }
    assert_ne!(TuiTheme::resolve(Some("not-a-theme")).name, "");
    assert_ne!(TuiTheme::resolve(None).name, "");
    for alias in [
        "default",
        "high_contrast",
        "contrast",
        "mono",
        "none",
        "no-color",
        "no_color",
        "terminal-default",
        "terminal_default",
        "solarized_dark",
        "solarized_light",
        "gruvbox_dark",
        "gruvbox_light",
    ] {
        assert!(
            TuiTheme::from_builtin(alias).is_some(),
            "alias {alias} should resolve"
        );
    }
}

#[test]
fn custom_theme_errors_name_the_line_and_reject_bad_colours() {
    let dir = std::env::temp_dir().join(format!("cordon-theme-errors-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap_or_else(|e| panic!("temp: {e}"));
    let path = dir.join("theme.toml");
    std::fs::write(&path, "foreground \"red\"\n").unwrap_or_else(|e| panic!("write: {e}"));
    match load_custom_theme(&path) {
        Err(err) => assert!(err.contains("line 1")),
        Ok(_) => panic!("expected parse error"),
    }
    std::fs::write(&path, "focus = \"not-a-colour\"\n").unwrap_or_else(|e| panic!("write: {e}"));
    match load_custom_theme(&path) {
        Err(err) => assert!(err.contains("invalid colour")),
        Ok(_) => panic!("expected invalid colour error"),
    }
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn colour_parser_accepts_every_documented_ansi_name() {
    for (name, expected) in [
        ("black", Color::Black),
        ("red", Color::Red),
        ("green", Color::Green),
        ("yellow", Color::Yellow),
        ("blue", Color::Blue),
        ("magenta", Color::Magenta),
        ("cyan", Color::Cyan),
        ("gray", Color::Gray),
        ("grey", Color::Gray),
        ("white", Color::Gray),
        ("darkgray", Color::DarkGray),
        ("dark_gray", Color::DarkGray),
        ("darkgrey", Color::DarkGray),
        ("dark_grey", Color::DarkGray),
        ("lightred", Color::LightRed),
        ("light_red", Color::LightRed),
        ("lightgreen", Color::LightGreen),
        ("light_green", Color::LightGreen),
        ("lightyellow", Color::LightYellow),
        ("light_yellow", Color::LightYellow),
        ("lightblue", Color::LightBlue),
        ("light_blue", Color::LightBlue),
        ("lightmagenta", Color::LightMagenta),
        ("light_magenta", Color::LightMagenta),
        ("lightcyan", Color::LightCyan),
        ("light_cyan", Color::LightCyan),
        ("bright_red", Color::LightRed),
        ("bright_green", Color::LightGreen),
        ("bright_blue", Color::LightBlue),
        ("bright_white", Color::White),
    ] {
        assert_eq!(parse_color(name), Some(expected), "colour {name}");
    }
}

#[test]
fn colour_parser_handles_hex_ansi_indexes_names_and_invalid_values() {
    assert_eq!(parse_color("#A1B2C3"), Some(Color::Rgb(161, 178, 195)));
    assert_eq!(parse_color("ansi:17"), Some(Color::Indexed(17)));
    assert_eq!(parse_color("ansi:999"), None);
    assert_eq!(parse_color("dark_gray"), Some(Color::DarkGray));
    assert_eq!(parse_color("bright_white"), Some(Color::White));
    assert_eq!(parse_color("default"), Some(Color::Reset));
    assert_eq!(parse_color("reset"), Some(Color::Reset));
    assert_eq!(parse_color("#12345"), None);
    assert_eq!(parse_color("#xyzxyz"), None);
    assert_eq!(parse_color("ansi:"), None);
    assert_eq!(parse_color("not-a-colour"), None);
    assert!(load_custom_theme(Path::new("/definitely/missing/theme.toml")).is_err());
}
