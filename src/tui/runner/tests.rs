use super::{inject_shell_prompt, launch_outcome, prepare_action_launch, sandbox_shell_argv};
use crate::api::CordonControlPlane;
use crate::domain::Verdict;
use crate::tui::snapshot::render_tui_snapshot;
use crate::tui::theme::TuiTheme;
use crate::tui::{TuiApp, TuiLaunchAction};

#[test]
fn shell_helpers_select_a_shell_and_inject_prompt_before_chdir() {
    let shell = sandbox_shell_argv();
    assert_ne!(shell, Vec::<String>::new());
    assert!(shell[0] == "/bin/bash" || shell[0] == "/bin/sh");

    let app = TuiApp::new("ai-agent", None);
    let (_, mut plan) = app
        .compile_active_plan(&[])
        .unwrap_or_else(|e| panic!("plan: {e}"));
    inject_shell_prompt(&mut plan, "ai-agent");
    let chdir = plan
        .bwrap_argv
        .iter()
        .position(|arg| arg == "--chdir")
        .unwrap_or(usize::MAX);
    assert!(
        plan.bwrap_argv[..chdir]
            .windows(3)
            .any(|w| { w[0] == "--setenv" && w[1] == "PS1" && w[2].contains("cordon:ai-agent") })
    );
}

#[test]
fn prepare_action_launch_covers_shell_custom_config_and_repl_error_paths() {
    let app = TuiApp::new("ai-agent", None);
    for action in [
        TuiLaunchAction::SandboxShell,
        TuiLaunchAction::CustomCommand(vec!["true".to_owned()]),
        TuiLaunchAction::RunSelectedConfig,
    ] {
        let prepared = prepare_action_launch(&app, &action)
            .unwrap_or_else(|e| panic!("prepare {action:?}: {e}"));
        assert_ne!(prepared.live_argv, Vec::<String>::new());
        assert_ne!(prepared.profile, "");
    }
    assert!(prepare_action_launch(&app, &TuiLaunchAction::InteractiveRepl).is_err());
}

#[test]
fn launch_outcome_formats_each_action_and_sets_wait_policy() {
    let app = TuiApp::new("ai-agent", None);
    for action in [
        TuiLaunchAction::SandboxShell,
        TuiLaunchAction::CustomCommand(vec!["true".to_owned()]),
        TuiLaunchAction::RunSelectedConfig,
    ] {
        let prepared = prepare_action_launch(&app, &action)
            .unwrap_or_else(|e| panic!("prepare {action:?}: {e}"));
        let (subject, event, message, wait) = launch_outcome(&action, &prepared, 0);
        assert_ne!(subject, "");
        assert_ne!(event, "");
        assert_ne!(message, "");
        if event != "TUI_SANDBOX_SHELL" {
            assert!(wait);
        }
    }
}

#[test]
fn render_tui_snapshot_handles_compact_and_wide_terminals() {
    let plane = CordonControlPlane::new();
    for (width, height) in [(40, 10), (80, 24), (160, 48)] {
        let snapshot = render_tui_snapshot(&plane, width, height)
            .unwrap_or_else(|e| panic!("snapshot {width}x{height}: {e}"));
        assert_ne!(snapshot, "");
        if width >= 80 {
            assert!(snapshot.contains("CORDON"));
            assert!(snapshot.contains("AGPL-3.0-only"));
        }
    }
}

#[test]
fn render_tui_snapshot_produces_header_and_footer() {
    let plane = CordonControlPlane::new();
    let snap = render_tui_snapshot(&plane, 120, 36).unwrap_or_else(|e| panic!("snapshot: {e}"));
    assert!(snap.contains("Developed by PyCentric"));
    assert!(snap.contains("Recent Audit Telemetry"));
}

#[test]
fn render_tui_snapshot_formats_allow_block_and_audit_events() {
    use crate::domain::{AuditEvent, EnforcementPlane, Severity, Verdict};
    use crate::ports::AuditSinkPort;
    let plane = CordonControlPlane::new();
    for (verdict, subject) in [
        (Verdict::Allow, "allowed-subject"),
        (Verdict::Block, "blocked-subject"),
        (Verdict::Audit, "audit-subject"),
    ] {
        plane.record_event(AuditEvent {
            event_id: "test".to_owned(),
            timestamp: "2026-01-01T00:00:00Z".to_owned(),
            plane: EnforcementPlane::Mitmproxy,
            severity: Severity::Info,
            verdict,
            profile: "ai-agent".to_owned(),
            subject: subject.to_owned(),
            details: std::collections::BTreeMap::new(),
        });
    }
    let snap = render_tui_snapshot(&plane, 120, 36).unwrap_or_else(|e| panic!("snapshot: {e}"));
    assert!(snap.contains("blocked-subject"));
    assert!(snap.contains("audit-subject"));
}

#[test]
fn render_tui_snapshot_includes_all_profiles() {
    let plane = CordonControlPlane::new();
    // Use larger height to ensure all 10 profiles fit
    let output = render_tui_snapshot(&plane, 100, 30)
        .unwrap_or_else(|error| panic!("test operation failed: {error:?}"));
    for profile in [
        "ai-agent",
        "untrusted-code",
        "package-build",
        "network-audit",
        "gui-desktop",
        "airgapped",
        "rust-dev",
        "go-dev",
        "python-dev",
        "flutter-dev",
    ] {
        assert!(output.contains(profile), "Missing profile: {profile}");
    }
}

#[test]
fn prepare_action_launch_sandbox_shell() {
    let app = TuiApp::new("ai-agent", None);
    let result = prepare_action_launch(&app, &TuiLaunchAction::SandboxShell);
    assert!(result.is_ok());
    let prepared = result.unwrap_or_else(|error| panic!("test operation failed: {error:?}"));
    assert_eq!(prepared.label, "sandbox shell");
    assert!(prepared.live_argv.len() >= 2);
    assert_eq!(prepared.profile, "ai-agent");
}

#[test]
fn prepare_action_launch_custom_command() {
    let app = TuiApp::new("ai-agent", None);
    let result = prepare_action_launch(
        &app,
        &TuiLaunchAction::CustomCommand(vec!["echo".to_owned(), "hello".to_owned()]),
    );
    assert!(result.is_ok());
    let prepared = result.unwrap_or_else(|error| panic!("test operation failed: {error:?}"));
    assert_eq!(prepared.label, "echo hello");
    assert!(prepared.live_argv.contains(&"echo".to_owned()));
    assert!(prepared.live_argv.contains(&"hello".to_owned()));
}

#[test]
fn prepare_action_launch_run_selected_config() {
    let mut app = TuiApp::new("ai-agent", None);
    app.selected_config_idx = 0;
    let result = prepare_action_launch(&app, &TuiLaunchAction::RunSelectedConfig);
    assert!(result.is_ok());
    let prepared = result.unwrap_or_else(|error| panic!("test operation failed: {error:?}"));
    assert!(prepared.label.contains("ai-agent") || prepared.label.contains("opencode"));
}

#[test]
fn prepare_action_launch_repl_rejected() {
    let app = TuiApp::new("ai-agent", None);
    let result = prepare_action_launch(&app, &TuiLaunchAction::InteractiveRepl);
    assert!(result.is_err());
    assert!(
        result
            .err()
            .unwrap_or_else(|| panic!("expected an error"))
            .to_string()
            .contains("interactive REPL is launched without a Bubblewrap action")
    );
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
    assert!(message.contains("status 0"));
    assert!(!wait);

    let (subject, event, message, wait) = launch_outcome(&action, &prepared, 1);
    assert_eq!(subject, "shell (ai-agent) -> exit 1");
    assert_eq!(event, "TUI_SANDBOX_SHELL");
    assert!(message.contains("status 1"));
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
    assert!(message.contains("exited with status 0"));
    assert!(wait);

    let (subject, event, message, wait) = launch_outcome(&action, &prepared, 101);
    assert_eq!(subject, "cmd 'cargo build' -> exit 101");
    assert_eq!(event, "TUI_CUSTOM_COMMAND");
    assert!(message.contains("exited with status 101"));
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
    assert!(message.contains("exited with status 0"));
    assert!(wait);
}

#[test]
fn tui_theme_builtins_and_cycling() {
    use crate::tui::TuiTheme;
    // Test that all built-in themes can be created
    for name in [
        "dark",
        "light",
        "warm-paper",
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
        let theme = TuiTheme::named(name);
        assert!(!theme.name.is_empty(), "Theme {name} has empty name");
        assert_eq!(theme.name, name);
    }

    // Test cycling through themes via TuiApp
    let mut app = TuiApp::new("ai-agent", None);
    let initial_name = app.theme.name.clone();
    for _ in 0..12 {
        app.cycle_theme();
        assert_ne!(app.theme.name, "");
    }
    assert_ne!(app.theme.name, initial_name);
}

#[test]
fn tui_pane_cycling() {
    use crate::tui::TuiPane;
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
    let initial_name = app.theme.name.clone();
    for _ in 0..12 {
        app.cycle_theme();
        assert_ne!(app.theme.name, "");
    }
    assert_ne!(app.theme.name, initial_name);
}

#[test]
fn tui_app_compile_plan_with_new_profiles() {
    let mut app = TuiApp::new("rust-dev", None);
    app.selected_profile_idx = 6;
    let (profile, plan) = app
        .compile_active_plan(&[])
        .unwrap_or_else(|error| panic!("test operation failed: {error:?}"));
    assert_eq!(profile.name, "rust-dev");
    // The plan includes bwrap and the command
    assert!(
        plan.full_argv
            .iter()
            .any(|s| s.contains("cargo") || s.contains("rust"))
    );

    app.selected_profile_idx = 7;
    let (profile, plan) = app
        .compile_active_plan(&[])
        .unwrap_or_else(|error| panic!("test operation failed: {error:?}"));
    assert_eq!(profile.name, "go-dev");
    assert!(plan.full_argv.iter().any(|s| s.contains("go")));

    app.selected_profile_idx = 8;
    let (profile, plan) = app
        .compile_active_plan(&[])
        .unwrap_or_else(|error| panic!("test operation failed: {error:?}"));
    assert_eq!(profile.name, "python-dev");
    assert!(
        plan.full_argv
            .iter()
            .any(|s| s.contains("python") || s.contains("python3"))
    );

    app.selected_profile_idx = 9;
    let (profile, plan) = app
        .compile_active_plan(&[])
        .unwrap_or_else(|error| panic!("test operation failed: {error:?}"));
    assert_eq!(profile.name, "flutter-dev");
    assert!(plan.full_argv.iter().any(|s| s.contains("flutter")));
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
    let initial_name = app.theme.name.clone();
    app.cycle_theme();
    assert_ne!(app.theme.name, initial_name);

    app.theme = TuiTheme::named("dracula");
    assert_eq!(app.theme.name, "dracula");
}

#[test]
fn tui_app_group_toggling() {
    let mut app = TuiApp::new("ai-agent", None);

    app.selected_group_idx = 0;
    let initial_cmd_groups = app.enabled_command_groups.clone();
    app.toggle_selected_group();
    assert_ne!(app.enabled_command_groups, initial_cmd_groups);

    app.toggle_selected_group();
    // Order may vary, check that we have the same groups
    assert_eq!(app.enabled_command_groups.len(), initial_cmd_groups.len());
    for g in &initial_cmd_groups {
        assert!(app.enabled_command_groups.contains(g));
    }

    if let Some(dir_idx) = app.group_entries.iter().position(|(is_dir, _, _)| *is_dir) {
        app.selected_group_idx = dir_idx;
        let initial_dir_groups = app.enabled_directory_groups.clone();
        app.toggle_selected_group();
        assert_ne!(app.enabled_directory_groups, initial_dir_groups);
        app.toggle_selected_group();
        assert_eq!(app.enabled_directory_groups.len(), initial_dir_groups.len());
        for g in &initial_dir_groups {
            assert!(app.enabled_directory_groups.contains(g));
        }
    }
}
