//! Interaction tests that drive the keyboard path without a display server.

use gpui::{KeyDownEvent, Keystroke, TestAppContext};

use super::*;

fn key(key: &str, modifiers: gpui::Modifiers) -> KeyDownEvent {
    KeyDownEvent {
        keystroke: Keystroke {
            key: key.to_owned(),
            modifiers,
            ..Default::default()
        },
        is_held: false,
        prefer_character_input: false,
    }
}

fn composed_key(key: &str, character: &str) -> KeyDownEvent {
    KeyDownEvent {
        keystroke: Keystroke {
            key: key.to_owned(),
            key_char: Some(character.to_owned()),
            ..Default::default()
        },
        is_held: false,
        prefer_character_input: true,
    }
}

#[gpui::test]
fn keyboard_edits_fields_and_handles_dialogs(cx: &mut TestAppContext) {
    let api = ApiClient::new("http://127.0.0.1:1", None).unwrap_or_else(|e| panic!("api: {e}"));
    let window = cx.add_window(|_window, cx| CordonApp::new(api, cx));
    let result = window.update(cx, |app, window, cx| {
        app.set_text(Field::Name, "");
        app.active_field = Field::Name;
        window.focus(&app.focus, cx);
        app.handle_key(&key("a", gpui::Modifiers::default()), window, cx);
        app.handle_key(&key("b", gpui::Modifiers::default()), window, cx);
        app.handle_key(&composed_key("e", "é"), window, cx);
        assert_eq!(app.text(Field::Name), "abé");
        assert_eq!(app.form.name, "abé");
        assert!(app.form_revision > 0);

        app.handle_key(&key("tab", gpui::Modifiers::default()), window, cx);
        assert_eq!(app.active_field, Field::Profile);
        app.handle_key(
            &key(
                "tab",
                gpui::Modifiers {
                    shift: true,
                    ..Default::default()
                },
            ),
            window,
            cx,
        );
        assert_eq!(app.active_field, Field::Name);

        app.active_field = Field::SimUrl;
        app.set_text(Field::SimUrl, "");
        app.handle_key(&key("enter", gpui::Modifiers::default()), window, cx);
        assert!(
            app.error
                .as_deref()
                .is_some_and(|error| error.contains("URL"))
        );

        app.confirm = Some(ConfirmAction::DiscardAndNew);
        app.handle_key(&key("escape", gpui::Modifiers::default()), window, cx);
        assert!(app.confirm.is_none());
        app.confirm = Some(ConfirmAction::DiscardAndNew);
        app.handle_key(&key("enter", gpui::Modifiers::default()), window, cx);
        assert!(app.confirm.is_none());
    });
    result.unwrap_or_else(|e| panic!("update: {e}"));
}

#[gpui::test]
fn simulator_tab_order_stays_inside_the_simulator(cx: &mut TestAppContext) {
    let api = ApiClient::new("http://127.0.0.1:1", None).unwrap_or_else(|e| panic!("api: {e}"));
    let window = cx.add_window(|_window, cx| CordonApp::new(api, cx));
    let result = window.update(cx, |app, window, cx| {
        app.active_field = Field::SimProfile;
        app.handle_key(&key("tab", gpui::Modifiers::default()), window, cx);
        assert_eq!(app.active_field, Field::SimUrl);
        app.handle_key(&key("tab", gpui::Modifiers::default()), window, cx);
        assert_eq!(app.active_field, Field::SimMethod);
        app.handle_key(&key("tab", gpui::Modifiers::default()), window, cx);
        assert_eq!(app.active_field, Field::SimBody);
        app.handle_key(
            &key(
                "tab",
                gpui::Modifiers {
                    control: true,
                    ..Default::default()
                },
            ),
            window,
            cx,
        );
        assert_eq!(app.active_field, Field::SimProfile);
        app.handle_key(
            &key(
                "tab",
                gpui::Modifiers {
                    control: true,
                    shift: true,
                    ..Default::default()
                },
            ),
            window,
            cx,
        );
        assert_eq!(app.active_field, Field::SimBody);
    });
    result.unwrap_or_else(|e| panic!("update: {e}"));
}

#[gpui::test]
fn validation_paths_and_local_transitions_stay_consistent(cx: &mut TestAppContext) {
    let api = ApiClient::new("http://127.0.0.1:1", None).unwrap_or_else(|e| panic!("api: {e}"));
    let window = cx.add_window(|_window, cx| CordonApp::new(api, cx));
    let result = window.update(cx, |app, _window, cx| {
        app.save(cx);
        assert!(app.error.as_deref().is_some_and(|e| e.contains("saving")));
        app.run(cx);
        assert!(app.error.as_deref().is_some_and(|e| e.contains("running")));
        app.delete(cx);
        assert!(app.error.as_deref().is_some_and(|e| e.contains("deleting")));
        app.compile(cx);
        assert!(
            app.error
                .as_deref()
                .is_some_and(|e| e.contains("compiling"))
        );
        app.stop(cx);
        assert!(app.error.as_deref().is_some_and(|e| e.contains("stopping")));
        app.create_snapshot(cx);
        assert!(app.error.as_deref().is_some_and(|e| e.contains("snapshot")));

        app.apply_snapshot("warm-01");
        assert!(app.form.microvm_enabled);
        assert_eq!(app.text(Field::VmSnapshot), "warm-01");
        assert_eq!(app.text(Field::VmDisk), "snapshot-restore");
        assert_eq!(app.tab, PanelTab::Snapshots);

        app.apply_image(&ImageInfo {
            kind: "kernel".to_owned(),
            path: "/k".to_owned(),
            name: "k".to_owned(),
            size_bytes: 1,
        });
        assert_eq!(app.text(Field::VmKernel), "/k");
        app.apply_image(&ImageInfo {
            kind: "rootfs".to_owned(),
            path: "/r".to_owned(),
            name: "r".to_owned(),
            size_bytes: 1,
        });
        assert_eq!(app.text(Field::VmRootfs), "/r");

        app.apply_preset(SimulatorPreset::BlockDoh);
        assert!(app.text(Field::SimUrl).contains("1.1.1.1"));
        assert_eq!(app.text(Field::SimMethod), "GET");
        assert!(app.decision.is_none());

        app.set_text(Field::Config, "");
        app.preview_config(cx);
        assert!(
            app.error
                .as_deref()
                .is_some_and(|e| e.contains("Cordonfile"))
        );
        app.set_text(Field::Config, "profile = \"ai-agent\"");
        app.set_text(Field::Command, "\"unterminated");
        app.preview_config(cx);
        assert!(
            app.error
                .as_deref()
                .is_some_and(|e| e.contains("unterminated"))
        );

        app.set_text(Field::Name, "changed");
        app.request_new();
        assert_eq!(app.confirm, Some(ConfirmAction::DiscardAndNew));
        app.cancel_confirm();
        assert!(app.confirm.is_none());

        app.apply_template(&Template {
            slug: "opencode".to_owned(),
            base_profile: "package-build".to_owned(),
            summary: String::new(),
            default_filename: "Cordonfile".to_owned(),
        });
        assert_eq!(app.text(Field::Profile), "package-build");

        app.toggle_microvm(false);
        assert!(!app.form.microvm_enabled);
        app.set_select(Field::VmBackend, "firecracker".to_owned());
        app.set_select(Field::VmDisk, "virtio-fs-live".to_owned());
        assert_eq!(app.text(Field::VmDisk), "ephemeral-tmpfs");
    });
    result.unwrap_or_else(|e| panic!("update: {e}"));
}

#[gpui::test]
fn diagnostics_report_connection_state_without_the_token(cx: &mut TestAppContext) {
    let api = ApiClient::new("http://127.0.0.1:1", Some("super-secret-token".to_owned()))
        .unwrap_or_else(|e| panic!("api: {e}"));
    let window = cx.add_window(|_window, cx| CordonApp::new(api, cx));
    let result = window.update(cx, |app, _window, _cx| {
        let report = app.diagnostics();
        assert!(report.contains("http://127.0.0.1:1"));
        assert!(report.contains("bearer token"));
        assert!(report.contains("Cordon GPUI"));
        assert!(!report.contains("super-secret-token"));
        app.tab = PanelTab::Connection;
        assert_eq!(app.tab.key(), "nav.connection");
    });
    result.unwrap_or_else(|e| panic!("update: {e}"));
}

#[gpui::test]
fn inventory_filters_are_deterministic(cx: &mut TestAppContext) {
    let api = ApiClient::new("http://127.0.0.1:1", None).unwrap_or_else(|e| panic!("api: {e}"));
    let window = cx.add_window(|_window, cx| CordonApp::new(api, cx));
    let result = window.update(cx, |app, _window, _cx| {
        app.jobs = vec![
            crate::api::Job {
                job_id: "job-alpha".to_owned(),
                sandbox_id: "sandbox-1".to_owned(),
                status: crate::api::JobStatus::Running,
                pid: Some(1),
                exit_code: None,
                started_at: "2026-01-01T00:00:00Z".to_owned(),
                ended_at: None,
                command: vec!["cargo".to_owned(), "build".to_owned()],
            },
            crate::api::Job {
                job_id: "job-beta".to_owned(),
                sandbox_id: "sandbox-2".to_owned(),
                status: crate::api::JobStatus::Failed,
                pid: Some(2),
                exit_code: Some(7),
                started_at: "2026-01-02T00:00:00Z".to_owned(),
                ended_at: Some("2026-01-02T00:01:00Z".to_owned()),
                command: vec!["cargo".to_owned(), "test".to_owned()],
            },
        ];
        app.set_text(Field::JobSearch, "beta");
        assert_eq!(app.filtered_jobs().len(), 1);
        assert_eq!(app.filtered_jobs()[0].job_id, "job-beta");
        app.set_text(Field::JobSearch, "");
        app.job_running_only = true;
        assert_eq!(app.filtered_jobs().len(), 1);
        assert_eq!(app.filtered_jobs()[0].job_id, "job-alpha");
        app.job_running_only = false;

        app.events = vec![
            serde_json::json!({"severity":"INFO","verdict":"ALLOW","profile":"ai-agent","subject":"allowed"}),
            serde_json::json!({"severity":"CRITICAL","verdict":"BLOCK","profile":"untrusted-code","subject":"blocked"}),
        ];
        app.event_severity = Some("CRITICAL".to_owned());
        assert_eq!(app.filtered_events().len(), 1);
        assert_eq!(app.filtered_events()[0]["verdict"], "BLOCK");
        app.event_severity = None;
        app.event_verdict = Some("BLOCK".to_owned());
        assert_eq!(app.filtered_events().len(), 1);
        app.event_verdict = None;
        app.set_text(Field::EventSearch, "allowed");
        assert_eq!(app.filtered_events().len(), 1);
        assert!(app.events_jsonl().contains("allowed"));

        app.logs = vec!["one".to_owned(), "two".to_owned()];
        app.set_text(Field::LogSearch, "TWO");
        assert_eq!(app.filtered_logs(), vec!["two".to_owned()]);
        assert_eq!(app.logs_text(), "two");
    });
    result.unwrap_or_else(|e| panic!("update: {e}"));
}

#[gpui::test]
fn builder_generation_writes_config_and_command(cx: &mut TestAppContext) {
    let api = ApiClient::new("http://127.0.0.1:1", None).unwrap_or_else(|e| panic!("api: {e}"));
    let window = cx.add_window(|_window, cx| CordonApp::new(api, cx));
    let result = window.update(cx, |app, _window, cx| {
        app.form.profile = "ai-agent".to_owned();
        app.form.name = "builder-demo".to_owned();
        app.form.workspace = "/work".to_owned();
        app.form.command = "/bin/bash --norc".to_owned();
        app.builder
            .push(
                crate::cordonfile_builder::BuilderDirective::Mount,
                "/data:ro",
            )
            .unwrap_or_else(|e| panic!("mount: {e}"));
        app.builder
            .push(
                crate::cordonfile_builder::BuilderDirective::Env,
                "TOKEN=abc",
            )
            .unwrap_or_else(|e| panic!("env: {e}"));
        app.generate_cordonfile(cx);
        let config = app.text(Field::Config);
        assert!(config.contains("FROM ai-agent"));
        assert!(config.contains("MOUNT \"/data:ro\""));
        assert!(config.contains("ENV TOKEN=\"abc\""));
        assert_eq!(app.text(Field::ConfigFormat), "cordonfile");
        assert_eq!(app.text(Field::Command), "/bin/bash --norc");
    });
    result.unwrap_or_else(|e| panic!("update: {e}"));
}
