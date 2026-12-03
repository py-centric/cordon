use std::path::PathBuf;

use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};

use super::{handle_tui_key_event, parse_command_line};
use crate::repl::ReplNetMode;
use crate::tui::{TuiApp, TuiLaunchAction, TuiPane};

fn key(code: KeyCode) -> KeyEvent {
    KeyEvent::new(code, KeyModifiers::NONE)
}

#[test]
fn command_line_parser_preserves_quotes_escapes_and_reports_errors() {
    assert_eq!(
        parse_command_line(r#"printf "%s\n" "hello world" 'single quoted'"#)
            .unwrap_or_else(|e| panic!("parse: {e}")),
        vec![
            "printf".to_owned(),
            "%s\\n".to_owned(),
            "hello world".to_owned(),
            "single quoted".to_owned(),
        ]
    );
    assert_eq!(
        parse_command_line(r"echo a\ b").unwrap_or_else(|e| panic!("parse: {e}")),
        vec!["echo".to_owned(), "a b".to_owned()]
    );
    assert!(parse_command_line("echo 'unterminated").is_err());
    assert!(parse_command_line("echo trailing\\").is_err());
    assert_eq!(
        parse_command_line("   ").unwrap_or_else(|e| panic!("parse: {e}")),
        Vec::<String>::new()
    );
}

#[test]
fn navigation_keys_switch_panes_and_move_selection() {
    let mut app = TuiApp::new("ai-agent", Some(PathBuf::from(".")));
    assert_eq!(app.active_pane, TuiPane::Profiles);

    handle_tui_key_event(&mut app, key(KeyCode::Tab));
    assert_eq!(app.active_pane, TuiPane::Configs);
    handle_tui_key_event(&mut app, key(KeyCode::BackTab));
    assert_eq!(app.active_pane, TuiPane::Profiles);

    handle_tui_key_event(&mut app, key(KeyCode::Char('j')));
    assert_eq!(app.selected_profile_idx, 1);
    handle_tui_key_event(&mut app, key(KeyCode::Char('k')));
    assert_eq!(app.selected_profile_idx, 0);

    handle_tui_key_event(&mut app, key(KeyCode::Char('2')));
    assert_eq!(app.active_pane, TuiPane::Configs);
    handle_tui_key_event(&mut app, key(KeyCode::Down));
    handle_tui_key_event(&mut app, key(KeyCode::Up));

    handle_tui_key_event(&mut app, key(KeyCode::Char('3')));
    assert_eq!(app.active_pane, TuiPane::Groups);
    handle_tui_key_event(&mut app, key(KeyCode::Down));
    handle_tui_key_event(&mut app, key(KeyCode::Up));
    handle_tui_key_event(&mut app, key(KeyCode::Char(' ')));

    handle_tui_key_event(&mut app, key(KeyCode::Char('4')));
    assert_eq!(app.active_pane, TuiPane::Telemetry);
    handle_tui_key_event(&mut app, key(KeyCode::Down));
    handle_tui_key_event(&mut app, key(KeyCode::Up));
}

#[test]
fn pane_shortcuts_telemetry_scroll_and_quit_paths_are_covered() {
    let mut app = TuiApp::new("ai-agent", Some(PathBuf::from(".")));
    for (key_char, expected) in [
        ('1', TuiPane::Profiles),
        ('2', TuiPane::Configs),
        ('3', TuiPane::Groups),
        ('4', TuiPane::Telemetry),
    ] {
        handle_tui_key_event(&mut app, key(KeyCode::Char(key_char)));
        assert_eq!(app.active_pane, expected);
    }
    handle_tui_key_event(&mut app, key(KeyCode::Down));
    handle_tui_key_event(&mut app, key(KeyCode::Down));
    handle_tui_key_event(&mut app, key(KeyCode::Up));
    handle_tui_key_event(&mut app, key(KeyCode::Char(' ')));
    handle_tui_key_event(&mut app, key(KeyCode::Enter));
    handle_tui_key_event(&mut app, key(KeyCode::Esc));
    assert!(app.should_quit);
}

#[test]
fn direct_network_requires_confirmation_and_theme_key_cycles() {
    let mut app = TuiApp::new("ai-agent", Some(PathBuf::from(".")));
    handle_tui_key_event(&mut app, key(KeyCode::Char('n')));
    assert_eq!(app.net_mode, ReplNetMode::Airgap);
    assert!(!app.confirm_direct_net);
    handle_tui_key_event(&mut app, key(KeyCode::Char('n')));
    assert_eq!(app.net_mode, ReplNetMode::Airgap);
    assert!(app.confirm_direct_net);
    assert!(app.status_message.contains("Press n again"));
    handle_tui_key_event(&mut app, key(KeyCode::Char('n')));
    assert_eq!(app.net_mode, ReplNetMode::Direct);
    handle_tui_key_event(&mut app, key(KeyCode::Char('n')));
    assert_eq!(app.net_mode, ReplNetMode::Auto);

    let before = app.theme.name.clone();
    handle_tui_key_event(&mut app, key(KeyCode::Char('t')));
    assert_ne!(app.theme.name, before);
    assert!(app.status_message.contains("Colour theme"));
}

#[test]
fn command_input_rejects_empty_and_malformed_lines_without_launching() {
    let mut app = TuiApp::new("ai-agent", Some(PathBuf::from(".")));
    handle_tui_key_event(&mut app, key(KeyCode::Char('c')));
    handle_tui_key_event(&mut app, key(KeyCode::Enter));
    assert!(app.pending_launch.is_none());
    assert!(!app.input_mode);

    handle_tui_key_event(&mut app, key(KeyCode::Char('c')));
    for ch in "echo 'unterminated".chars() {
        handle_tui_key_event(&mut app, key(KeyCode::Char(ch)));
    }
    handle_tui_key_event(&mut app, key(KeyCode::Enter));
    assert!(app.pending_launch.is_none());
    assert!(app.input_mode);
    assert!(app.status_message.contains("Command parse error"));
    handle_tui_key_event(&mut app, key(KeyCode::Esc));
}

#[test]
fn action_keys_and_command_input_mode_work() {
    let mut app = TuiApp::new("ai-agent", Some(PathBuf::from(".")));

    handle_tui_key_event(&mut app, key(KeyCode::Char('n')));
    handle_tui_key_event(&mut app, key(KeyCode::Char('n')));
    handle_tui_key_event(&mut app, key(KeyCode::Char('n')));
    handle_tui_key_event(&mut app, key(KeyCode::Char('d')));
    assert!(app.status_message.contains("Host Doctor:"));

    handle_tui_key_event(&mut app, key(KeyCode::Char('s')));
    assert_eq!(app.pending_launch, Some(TuiLaunchAction::SandboxShell));
    handle_tui_key_event(&mut app, key(KeyCode::Char('r')));
    assert_eq!(app.pending_launch, Some(TuiLaunchAction::InteractiveRepl));
    handle_tui_key_event(&mut app, key(KeyCode::Char('x')));
    assert_eq!(app.pending_launch, Some(TuiLaunchAction::RunSelectedConfig));

    handle_tui_key_event(&mut app, key(KeyCode::Char(':')));
    assert!(app.input_mode);
    handle_tui_key_event(&mut app, key(KeyCode::Char('l')));
    handle_tui_key_event(&mut app, key(KeyCode::Char('s')));
    handle_tui_key_event(&mut app, key(KeyCode::Backspace));
    handle_tui_key_event(&mut app, key(KeyCode::Char('s')));
    handle_tui_key_event(&mut app, key(KeyCode::Enter));
    assert!(!app.input_mode);
    assert_eq!(
        app.pending_launch,
        Some(TuiLaunchAction::CustomCommand(vec!["ls".to_owned()]))
    );

    handle_tui_key_event(&mut app, key(KeyCode::Char('c')));
    handle_tui_key_event(
        &mut app,
        KeyEvent::new(KeyCode::Char('c'), KeyModifiers::CONTROL),
    );
    assert!(!app.input_mode);
    assert!(!app.should_quit);

    handle_tui_key_event(&mut app, key(KeyCode::Char('c')));
    handle_tui_key_event(&mut app, key(KeyCode::Esc));
    assert!(!app.input_mode);

    handle_tui_key_event(&mut app, key(KeyCode::Char('q')));
    assert!(app.should_quit);
}
