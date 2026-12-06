//! Tests for the structured Cordonfile builder.

use super::*;

#[test]
fn renders_supported_directives_in_canonical_order() {
    let mut draft = CordonfileDraft {
        profile: "ai-agent".to_owned(),
        name: "demo".to_owned(),
        workspace: "/work".to_owned(),
        ..CordonfileDraft::default()
    };
    for (directive, value) in [
        (BuilderDirective::Mount, "/data:ro"),
        (BuilderDirective::Mask, "rm"),
        (BuilderDirective::MaskDir, "/home/user/.ssh"),
        (BuilderDirective::Env, "TOKEN=abc"),
        (BuilderDirective::AllowDomain, "api.openai.com"),
        (BuilderDirective::DenyDomain, "telemetry.example.com"),
        (BuilderDirective::AllowBin, "rg"),
        (BuilderDirective::AllowGroup, "search-tools"),
        (BuilderDirective::MountGroup, "xdg-config:ro"),
        (BuilderDirective::Cmd, "/bin/bash --norc"),
    ] {
        draft
            .push(directive, value)
            .unwrap_or_else(|error| panic!("{directive:?}: {error}"));
    }
    let rendered = draft.render();
    let order = [
        "FROM ai-agent",
        "NAME \"demo\"",
        "WORKDIR \"/work\"",
        "ALLOW_GROUP \"search-tools\"",
        "ALLOW_BIN \"rg\"",
        "MOUNT_GROUP \"xdg-config:ro\"",
        "MOUNT \"/data:ro\"",
        "MASK \"rm\"",
        "MASK_DIR \"/home/user/.ssh\"",
        "ALLOW_DOMAIN \"api.openai.com\"",
        "DENY_DOMAIN \"telemetry.example.com\"",
        "ENV TOKEN=\"abc\"",
        "CMD [\"/bin/bash\", \"--norc\"]",
    ];
    let mut position = 0;
    for expected in order {
        let found = rendered[position..]
            .find(expected)
            .unwrap_or_else(|| panic!("missing {expected} in {rendered}"));
        position += found + expected.len();
    }
}

#[test]
fn rejects_unsafe_values() {
    let mut draft = CordonfileDraft::default();
    assert!(draft.push(BuilderDirective::Mount, "/data:bad").is_err());
    assert!(draft.push(BuilderDirective::Mount, "/data\n:ro").is_err());
    assert!(draft.push(BuilderDirective::Mask, "rm -rf").is_err());
    assert!(draft.push(BuilderDirective::Env, "BAD KEY=value").is_err());
    assert!(
        draft
            .push(BuilderDirective::AllowDomain, "https://example.com")
            .is_err()
    );
    assert!(
        draft
            .push(BuilderDirective::MountGroup, "group:bad")
            .is_err()
    );
    assert!(draft.push(BuilderDirective::Cmd, "echo a,b").is_err());
}

#[test]
fn parse_roundtrips_supported_directives() {
    let source = "FROM ai-agent\nNAME \"demo\"\nWORKDIR \"/work\"\nMOUNT \"/data:rw\"\nMASK \"rm\"\nMASK_DIR \"/secrets\"\nALLOW_DOMAIN \"api.openai.com\"\nDENY_DOMAIN \"telemetry.example.com\"\nENV TOKEN=\"abc\"\nALLOW_BIN \"rg\"\nALLOW_GROUP \"search-tools\"\nMOUNT_GROUP \"xdg-config:ro\"\nCMD [\"/bin/bash\", \"--norc\"]";
    let draft = CordonfileDraft::parse(source).unwrap_or_else(|error| panic!("{error}"));
    let rendered = draft.render();
    for expected in [
        "FROM ai-agent",
        "MOUNT \"/data:rw\"",
        "MASK \"rm\"",
        "ENV TOKEN=\"abc\"",
        "ALLOW_DOMAIN \"api.openai.com\"",
        "CMD [\"/bin/bash\", \"--norc\"]",
    ] {
        assert!(
            rendered.contains(expected),
            "{expected} missing from {rendered}"
        );
    }
}

#[test]
fn empty_draft_is_not_valid() {
    assert!(CordonfileDraft::default().validate().is_err());
}

#[test]
fn values_and_removal_cover_every_directive() {
    let mut draft = CordonfileDraft::default();
    for (directive, value) in [
        (BuilderDirective::Mount, "/data:rw"),
        (BuilderDirective::Mask, "rm"),
        (BuilderDirective::MaskDir, "/secrets"),
        (BuilderDirective::Env, "KEY=value"),
        (BuilderDirective::AllowDomain, "api.openai.com"),
        (BuilderDirective::DenyDomain, "telemetry.example.com"),
        (BuilderDirective::AllowBin, "rg"),
        (BuilderDirective::AllowGroup, "search-tools"),
        (BuilderDirective::MountGroup, "xdg-config:rw"),
        (BuilderDirective::Cmd, "/bin/true"),
    ] {
        draft
            .push(directive, value)
            .unwrap_or_else(|error| panic!("{directive:?}: {error}"));
        assert_eq!(draft.values(directive).len(), 1, "{directive:?}");
        draft.remove(directive, 0);
        assert!(draft.values(directive).is_empty(), "{directive:?}");
        draft.remove(directive, 99);
    }
}

#[test]
fn validation_rejects_bad_profile_workspace_and_hosts() {
    let mut draft = CordonfileDraft::default();
    assert!(draft.validate().is_err());
    draft.profile = "ai-agent".to_owned();
    assert!(draft.validate().is_err());
    draft.workspace = "/work".to_owned();
    assert!(draft.validate().is_ok());
    draft.allow_domains.push("https://example.com".to_owned());
    assert!(draft.validate().is_err());
    draft.allow_domains.clear();
    draft.mount_groups.push("group:bad".to_owned());
    assert!(draft.validate().is_err());
    draft.mount_groups.clear();
    draft.mount_groups.push("group".to_owned());
    assert!(draft.validate().is_ok());
}

#[test]
fn render_handles_empty_optional_fields_and_parse_ignores_unknowns() {
    let draft = CordonfileDraft {
        profile: "ai-agent".to_owned(),
        workspace: "/work".to_owned(),
        ..CordonfileDraft::default()
    };
    let rendered = draft.render();
    assert!(rendered.starts_with("FROM ai-agent"));
    assert!(!rendered.contains("NAME"));
    assert!(!rendered.contains("CMD"));

    let parsed = CordonfileDraft::parse(
        "FROM ai-agent\n# comment\nUNKNOWN value\nENV NOVALUE\nCMD []\nMOUNT \"/data\"\n",
    )
    .unwrap_or_else(|error| panic!("{error}"));
    assert_eq!(parsed.profile, "ai-agent");
    assert_eq!(parsed.mounts.len(), 1);
    assert!(!parsed.mounts[0].read_write);
    assert!(parsed.cmd.is_empty());
}

#[test]
fn push_rejects_unsafe_environment_and_command_values() {
    let mut draft = CordonfileDraft::default();
    assert!(draft.push(BuilderDirective::Env, "=value").is_err());
    assert!(draft.push(BuilderDirective::Env, "KEY=\"value\"").is_err());
    assert!(draft.push(BuilderDirective::Env, "KEY\n=value").is_err());
    assert!(
        draft
            .push(BuilderDirective::Cmd, "echo \"unterminated")
            .is_err()
    );
    assert!(
        draft
            .push(BuilderDirective::AllowDomain, "example.com/path")
            .is_err()
    );
    assert!(draft.push(BuilderDirective::Mask, "").is_err());
}
