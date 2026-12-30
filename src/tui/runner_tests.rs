//! Unit tests for `tui::runner` - covers snapshot rendering and launch preparation logic.

use super::{
    render_tui_snapshot, prepare_action_launch, launch_outcome, TuiApp, TuiLaunchAction,
    TuiTheme,
};
use crate::domain::Verdict;
use crate::tui::TuiPane;

#[test]
fn render_tui_snapshot_produces_valid_output() {
    let plane = crate::api::CordonControlPlane::new();
    let result = render_tui_snapshot(&plane, 100, 16);
    assert!(result.is_ok());
    let output = result.unwrap();
    assert!(!output.is_empty());
    // Should contain key UI elements
    assert!(output.contains("CORDON"));
    assert!(output.contains("Workload Profiles"));
    assert!(output.contains("Audit Telemetry"));
    assert!(output.contains("PyCentric"));
}

#[test]
fn render_tui_snapshot_respects_dimensions() {
    let plane = crate::api::CordonControlPlane::new();
    // Small terminal
    let small = render_tui_snapshot(&plane, 80, 24).unwrap();
    assert!(!small.is_empty());
    // Large terminal
    let large = render_tui_snapshot(&plane, 200, 60).unwrap();
    assert!(!large.is_empty());
    assert!(large.len() > small.len());
}

#[test]
fn render_tui_snapshot_includes_all_profiles() {
    let plane = crate::api::CordonControlPlane::new();
    let output = render_tui_snapshot(&plane, 100, 16).unwrap();
    // Should contain all 10 profiles (6 original + 4 new language dev profiles)
    for profile in [
        "ai-agent", "untrusted-code", "package-build", "network-audit",
        "gui-desktop", "airgapped", "rust-dev", "go-dev", "python-dev", "flutter-dev"
    ] {
        assert!(output.contains(profile), "Missing profile: {}", profile);
    }
}

#[test]
fn prepare_action_launch_sandbox_shell() {
    let app = TuiApp::new("ai-agent", None);
    let result = prepare_action_launch(&app, &TuiLaunchAction::SandboxShell);
    assert!(result.is_ok());
    let prepared = result.unwrap();
    assert_eq!(prepared.label, "sandbox shell");
    assert!(prepared.live_argv.len() >= 2); // bwrap + command
    assert_eq!(prepared.profile, "ai-agent");
}

#[test]
fn prepare_action_launch_custom_command() {
    let app = TuiApp::new("ai-agent", None);
    let result = prepare_action_launch(&app, &TuiLaunchAction::CustomCommand(
        vec!["echo".to_owned(), "hello".to_owned()]
    ));
    assert!(result.is_ok());
    let prepared = result.unwrap();
    assert_eq!(prepared.label, "echo hello");
    assert!(prepared.live_argv.contains(&"echo".to_owned()));
    assert!(prepared.live_argv.contains(&"hello".to_owned()));
}

#[test]
fn prepare_action_launch_run_selected_config() {
    let mut app = TuiApp::new("ai-agent", None);
    app.selected_config_idx = 0; // First config (None = use profile directly)
    let result = prepare_action_launch(&app, &TuiLaunchAction::RunSelectedConfig);
    assert!(result.is_ok());
    let prepared = result.unwrap();
    assert!(prepared.label.contains("ai-agent") || prepared.label.contains("opencode"));
}

#[test]
fn prepare_action_launch_repl_rejected() {
    let app = TuiApp::new("ai-agent", None);
    let result = prepare_action_launch(&app, &TuiLaunchAction::InteractiveRepl);
    assert!(result.is_err());
    assert!(result.unwrap_err().to_string().contains("interactive REPL is launched without a Bubblewrap action"));
}

#[test]
fn launch_outcome_sandbox_shell() {
    let action = TuiLaunchAction::SandboxShell;
    let prepared = super::PreparedLaunch {
        live_argv: vec!["bwrap".to_owned(), "/bin/bash".to_owned()],
        notice: None,
        label: "sandbox shell".to_owned(),
        profile: "ai-agent".to_owned(),
        workspace: "/home/user/project".to_owned(),
    };
    let (subject, event, message, wait) = launch_outcome(&action, &prepared, 0);
    assert_eq!(subject, "shell (ai-agent) -> exit 0");
    assert_eq!(event, "TUI_SANDBOX_SHELL");
    assert!(message.contains("exit 0"));
    assert!(!wait);

    let (subject, event, message, wait) = launch_outcome(&action, &prepared, 1);
    assert_eq!(subject, "shell (ai-agent) -> exit 1");
    assert_eq!(event, "TUI_SANDBOX_SHELL");
    assert!(message.contains("exit 1"));
    assert!(wait);
}

#[test]
fn launch_outcome_custom_command() {
    let action = TuiLaunchAction::CustomCommand(vec!["cargo".to_owned(), "build".to_owned()]);
    let prepared = super::PreparedLaunch {
        live_argv: vec!["bwrap".to_owned(), "cargo".to_owned(), "build".to_owned()],
        notice: None,
        label: "cargo build".to_owned(),
        profile: "rust-dev".to_owned(),
        workspace: "/home/user/project".to_owned(),
    };
    let (subject, event, message, wait) = launch_outcome(&action, &prepared, 0);
    assert_eq!(subject, "cmd 'cargo build' -> exit 0");
    assert_eq!(event, "TUI_CUSTOM_COMMAND");
    assert!(message.contains("exit 0"));
    assert!(wait);

    let (subject, event, message, wait) = launch_outcome(&action, &prepared, 101);
    assert_eq!(subject, "cmd 'cargo build' -> exit 101");
    assert_eq!(event, "TUI_CUSTOM_COMMAND");
    assert!(message.contains("exit 101"));
    assert!(wait);
}

#[test]
fn launch_outcome_run_selected_config() {
    let action = TuiLaunchAction::RunSelectedConfig;
    let prepared = super::PreparedLaunch {
        live_argv: vec!["bwrap".to_owned(), "cargo".to_owned(), "test".to_owned()],
        notice: None,
        label: "config/opencode".to_owned(),
        profile: "ai-agent".to_owned(),
        workspace: "/home/user/project".to_owned(),
    };
    let (subject, event, message, wait) = launch_outcome(&action, &prepared, 0);
    assert_eq!(subject, "config 'config/opencode' -> exit 0");
    assert_eq!(event, "TUI_CONFIG_LAUNCH");
    assert!(message.contains("exit 0"));
    assert!(wait);
}

#[test]
fn tui_theme_variants_and_cycling() {
    assert_eq!(TuiTheme::Light.next(), TuiTheme::Dark);
    assert_eq!(TuiTheme::Dark.next(), TuiTheme::HighContrast);
    assert_eq!(TuiTheme::HighContrast.next(), TuiTheme::Light);
}

#[test]
fn tui_pane_cycling() {
    assert_eq!(TuiPane::Profiles.next(), TuiPane::Configs);
    assert_eq!(TuiPane::Configs.next(), TuiPane::Groups);
    assert_eq!(TuiPane::Groups.next(), TuiPane::Telemetry);
    assert_eq!(TuiPane::Telemetry.next(), TuiPane::Profiles);

    assert_eq!(TuiPane::Profiles.prev(), TuiPane::Telemetry);
    assert_eq!(TuiPane::Telemetry.prev(), TuiPane::Groups);
    assert_eq!(TuiPane::Groups.prev(), TuiPane::Configs);
    assert_eq!(TuiPane::Configs.prev(), TuiPane::Profiles);
}

#[test]
fn tui_app_theme_cycling() {
    let mut app = TuiApp::new("ai-agent", None);
    let initial = app.theme;
    for _ in 0..12 {
        app.cycle_theme();
        assert!(!app.theme.name.is_empty());
    }
    assert_ne!(app.theme, initial); // Should have cycled through all themes
}

#[test]
fn tui_app_compile_plan_with_new_profiles() {
    let mut app = TuiApp::new("rust-dev", None);
    app.selected_profile_idx = 6; // rust-dev is at index 6
    let (profile, plan) = app.compile_active_plan(&[]).unwrap();
    assert_eq!(profile.name, "rust-dev");
    assert!(plan.full_argv.contains(&"cargo".to_owned()));
    
    app.selected_profile_idx = 7; // go-dev
    let (profile, plan) = app.compile_active_plan(&[]).unwrap();
    assert_eq!(profile.name, "go-dev");
    assert!(plan.full_argv.contains(&"go".to_owned()));
    
    app.selected_profile_idx = 8; // python-dev
    let (profile, plan) = app.compile_active_plan(&[]).unwrap();
    assert_eq!(profile.name, "python-dev");
    assert!(plan.full_argv.contains(&"python3".to_owned()));
    
    app.selected_profile_idx = 9; // flutter-dev
    let (profile, plan) = app.compile_active_plan(&[]).unwrap();
    assert_eq!(profile.name, "flutter-dev");
    assert!(plan.full_argv.contains(&"flutter".to_owned()));
}

#[test]
fn tui_app_record_event_and_clamp_scroll() {
    let mut app = TuiApp::new("ai-agent", None);
    app.record_event(Verdict::Allow, "test-subject", "unit-test");
    app.record_event(Verdict::Block, "blocked", "unit-test");
    app.telemetry_scroll = 999;
    app.clamp_telemetry_scroll();
    assert!(app.telemetry_scroll <= app.max_telemetry_scroll());
}

#[test]
fn tui_app_theme_persistence() {
    let mut app = TuiApp::new("ai-agent", None);
    let initial = app.theme;
    app.cycle_theme();
    assert_ne!(app.theme, initial);
    
    // Test explicit theme selection
    app.theme = TuiTheme::named("dracula").unwrap_or(TuiTheme::Dark);
    assert_eq!(app.theme.name, "dracula");
}

#[test]
fn tui_app_group_toggling() {
    let mut app = TuiApp::new("ai-agent", None);
    
    // Toggle first command group (coreutils)
    app.selected_group_idx = 0;
    let initial_cmd_groups = app.enabled_command_groups.clone();
    app.toggle_selected_group();
    assert!(app.enabled_command_groups != initial_cmd_groups);
    
    // Toggle back
    app.toggle_selected_group();
    assert_eq!(app.enabled_command_groups, initial_cmd_groups);
    
    // Find and toggle a directory group
    if let Some(dir_idx) = app.group_entries.iter().position(|(is_dir, _, _)| *is_dir) {
        app.selected_group_idx = dir_idx;
        let initial_dir_groups = app.enabled_directory_groups.clone();
        app.toggle_selected_group();
        assert!(app.enabled_directory_groups != initial_dir_groups);
        app.toggle_selected_group();
        assert_eq!(app.enabled_directory_groups, initial_dir_groups);
    }
}