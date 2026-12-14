//! Tests for derived workbench state.

use super::*;

use crate::i18n::Locale;
use crate::theme::ThemePreset;

fn record(name: &str, profile: &str, id: &str) -> SandboxRecord {
    SandboxRecord {
        id: id.to_owned(),
        name: name.to_owned(),
        profile: profile.to_owned(),
        workspace: ".".to_owned(),
        command: vec!["true".to_owned()],
        memory_limit_mb: None,
        cpu_quota_percent: None,
        pids_max: None,
        status: crate::model::SandboxStatus::Configured,
        config_content: None,
        config_format: None,
        microvm: None,
        last_error: None,
        created_at: String::new(),
        updated_at: String::new(),
    }
}

fn profile(name: &str) -> Profile {
    Profile {
        name: name.to_owned(),
        description: String::new(),
        filesystem_mode: None,
        network_mode: None,
        protect_git_dir: None,
    }
}

#[test]
fn tabs_wrap_in_both_directions() {
    assert_eq!(tab_after(PanelTab::Plan, 1), PanelTab::Events);
    assert_eq!(tab_after(PanelTab::Plan, -1), PanelTab::Profiles);
    assert_eq!(tab_after(PanelTab::Profiles, 1), PanelTab::Plan);
    assert_eq!(tab_after(PanelTab::Connection, 1), PanelTab::Jobs);
    assert_eq!(tab_after(PanelTab::Settings, 1), PanelTab::Simulator);
    assert_eq!(tab_after(PanelTab::Simulator, -1), PanelTab::Settings);
    assert_eq!(
        PanelTab::OPERATOR_CONSOLE,
        [
            PanelTab::Simulator,
            PanelTab::Profiles,
            PanelTab::Plan,
            PanelTab::Events,
        ]
    );
}

#[test]
fn polling_backoff_is_bounded() {
    assert_eq!(poll_delay_for(0), Duration::from_secs(5));
    assert_eq!(poll_delay_for(1), Duration::from_secs(10));
    assert_eq!(poll_delay_for(4), Duration::from_secs(60));
    assert_eq!(poll_delay_for(99), Duration::from_secs(60));
}

#[test]
fn profile_and_backend_options_follow_inventory_and_capabilities() {
    assert_eq!(
        select_options_for(Field::Profile, &[], ""),
        vec![
            "ai-agent",
            "untrusted-code",
            "package-build",
            "network-audit",
            "airgapped"
        ]
    );
    assert_eq!(
        select_options_for(Field::Profile, &[profile("custom")], ""),
        vec!["custom"]
    );
    let backends = select_options_for(Field::VmBackend, &[], "");
    assert!(backends.contains(&"firecracker".to_owned()));
    assert!(!backends.contains(&"native-bwrap".to_owned()));
    let firecracker = select_options_for(Field::VmDisk, &[], "firecracker");
    assert!(!firecracker.contains(&"virtio-fs-live".to_owned()));
    let qemu = select_options_for(Field::VmDisk, &[], "qemu-microvm");
    assert!(!qemu.contains(&"snapshot-restore".to_owned()));
    let krun = select_options_for(Field::VmDisk, &[], "krun");
    assert_eq!(krun, vec!["virtio-fs-live"]);
    assert!(select_options_for(Field::ConfigFormat, &[], "").contains(&"cordonfile".to_owned()));
    assert_eq!(
        select_options_for(Field::SimMethod, &[], ""),
        vec!["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD"]
    );
    assert!(select_options_for(Field::Name, &[], "").is_empty());
    assert!(select_options_for(Field::SimProfile, &[], "").is_empty());
    assert_eq!(
        select_options_for(Field::SimProfile, &[profile("custom")], ""),
        vec!["custom"]
    );
}

#[test]
fn theme_labels_are_localized() {
    assert_eq!(theme_label_for(ThemePreset::Light, Locale::En), "Light");
    assert_eq!(
        theme_label_for(ThemePreset::WarmPaper, Locale::En),
        "Warm paper"
    );
    assert_eq!(
        theme_label_for(ThemePreset::HighContrast, Locale::En),
        "High Contrast (7:1)"
    );
    assert!(!theme_label_for(ThemePreset::Dark, Locale::Af).is_empty());
}

#[test]
fn operator_console_uses_plain_language_labels() {
    assert_eq!(verdict_label("ALLOW"), "Allowed");
    assert_eq!(verdict_label("BLOCK"), "Blocked");
    assert_eq!(verdict_label("AUDIT"), "Review");
    assert_eq!(verdict_label("UNKNOWN"), "Unavailable");
    assert_eq!(filesystem_label(Some("workspace_rw")), "Read and write");
    assert_eq!(network_label(Some("none")), "No network");
    assert!(verdict_explanation("ALLOWLIST_MISS").contains("allowlist"));
    assert!(verdict_explanation("SECRET_OPENAI_KEY").contains("credential"));
}

#[test]
fn search_matches_name_profile_and_id() {
    let records = vec![
        record("demo", "ai-agent", "id-1"),
        record("build", "package-build", "id-2"),
    ];
    assert_eq!(filter_sandboxes(&records, "").len(), 2);
    assert_eq!(filter_sandboxes(&records, "DEMO")[0].id, "id-1");
    assert_eq!(filter_sandboxes(&records, "package")[0].id, "id-2");
    assert_eq!(filter_sandboxes(&records, "id-1")[0].name, "demo");
    assert!(filter_sandboxes(&records, "missing").is_empty());
}
