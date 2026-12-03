use super::{
    inject_shell_prompt, launch_outcome, prepare_action_launch, render_tui_snapshot,
    sandbox_shell_argv,
};
use crate::api::CordonControlPlane;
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
