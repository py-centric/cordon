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
fn render_handles_empty_optional_fields_and_parse_rejects_unknowns() {
    let draft = CordonfileDraft {
        profile: "ai-agent".to_owned(),
        workspace: "/work".to_owned(),
        ..CordonfileDraft::default()
    };
    let rendered = draft.render();
    assert!(rendered.starts_with("FROM ai-agent"));
    assert!(!rendered.contains("NAME"));
    assert!(!rendered.contains("CMD"));

    for directive in [
        "UNKNOWN value",
        "ENV NOVALUE",
        "FS_MODE strict_ro",
        "PLUGIN x",
        "DESCRIPTION keep me",
        "VM_BACKEND firecracker",
        "ALLOW_POST example.com",
    ] {
        let source = format!("FROM ai-agent\nWORKDIR /work\n{directive}");
        assert!(CordonfileDraft::parse(&source).is_err(), "{directive}");
    }
}

fn valid_draft() -> CordonfileDraft {
    CordonfileDraft {
        profile: "ai-agent".to_owned(),
        name: "demo".to_owned(),
        workspace: "/work".to_owned(),
        ..CordonfileDraft::default()
    }
}

#[test]
fn all_directly_assigned_fields_are_validated_before_generation() {
    for attack in [
        "evil\"\nALLOW_BIN sh",
        "evil'quote",
        "evil\rFROM gui",
        "evil\0",
    ] {
        let mut draft = valid_draft();
        draft.name = attack.to_owned();
        assert!(draft.render_checked().is_err());
        draft = valid_draft();
        draft.profile = attack.to_owned();
        assert!(draft.render_checked().is_err());
        draft = valid_draft();
        draft.workspace = attack.to_owned();
        assert!(draft.render_checked().is_err());
        for directive in BuilderDirective::ALL {
            if directive == BuilderDirective::Cmd {
                continue;
            }
            draft = valid_draft();
            match directive {
                BuilderDirective::Mount => draft.mounts.push(MountEntry {
                    path: attack.to_owned(),
                    read_write: true,
                }),
                BuilderDirective::Mask => draft.mask_bins.push(attack.to_owned()),
                BuilderDirective::MaskDir => draft.mask_dirs.push(attack.to_owned()),
                BuilderDirective::Env => draft.env.push(EnvEntry {
                    key: "KEY".to_owned(),
                    value: attack.to_owned(),
                }),
                BuilderDirective::AllowDomain => draft.allow_domains.push(attack.to_owned()),
                BuilderDirective::DenyDomain => draft.deny_domains.push(attack.to_owned()),
                BuilderDirective::AllowBin => draft.allow_bins.push(attack.to_owned()),
                BuilderDirective::AllowGroup => draft.allow_groups.push(attack.to_owned()),
                BuilderDirective::MountGroup => draft.mount_groups.push(attack.to_owned()),
                BuilderDirective::Cmd => {}
            }
            assert!(draft.render_checked().is_err(), "{directive:?} {attack:?}");
        }
    }
}

#[test]
fn reserved_env_matches_backend_and_is_rejected_on_every_entry_path() {
    // Contract drift check against the canonical backend list, not a guessed subset.
    let backend = include_str!("../../src/config/mod.rs");
    let block = backend
        .split("pub const RESERVED_ENV_KEYS: &[&str] = &[")
        .nth(1)
        .and_then(|rest| rest.split("];").next())
        .unwrap_or_else(|| panic!("backend reserved-key declaration changed"));
    let backend_keys: Vec<_> = block
        .lines()
        .filter_map(|line| {
            line.trim()
                .strip_prefix('"')
                .and_then(|line| line.split('"').next())
        })
        .collect();
    assert_eq!(backend_keys, RESERVED_ENV_KEYS);
    for key in RESERVED_ENV_KEYS {
        let mut draft = valid_draft();
        assert!(
            draft
                .push(BuilderDirective::Env, &format!("{key}=injected"))
                .is_err()
        );
        draft.env.push(EnvEntry {
            key: (*key).to_owned(),
            value: "injected".to_owned(),
        });
        assert!(draft.render_checked().is_err());
        assert!(CordonfileDraft::parse(&format!("FROM ai-agent\nENV {key}=injected")).is_err());
    }
}

#[test]
fn backend_raw_command_uses_whitespace_not_shell_semantics() {
    let source = "FROM ai-agent\nWORKDIR /work\nCMD echo hello world";
    let draft = CordonfileDraft::parse(source).unwrap_or_else(|error| panic!("{error}"));
    assert_eq!(draft.cmd, ["echo", "hello", "world"]);
    assert_eq!(
        CordonfileDraft::parse(&draft.render()).unwrap_or_default(),
        draft
    );
    // The backend would retain quote fragments, not one quoted shell argument.
    // The builder cannot encode those fragments safely in its array serializer.
    assert!(CordonfileDraft::parse("FROM ai-agent\nCMD echo 'two words'").is_err());
}

#[test]
fn builder_subset_roundtrips_without_json_unescaping_or_argument_loss() {
    let source = r#"from ai-agent
NAME "demo"
WORKDIR "/work"
ALLOW_BIN rg jq
COMMAND_GROUP search-tools
DIR_GROUP xdg-config:rw
VOLUME_RO "/data with spaces"
MOUNT /other:/other:rw
ENV KEY=first
ENV KEY="second value"
CMD ["echo", "two words", "C:\raw\path", "a[b]"]
"#;
    let draft = CordonfileDraft::parse(source).unwrap_or_else(|error| panic!("{error}"));
    assert_eq!(draft.allow_bins, ["rg", "jq"]);
    assert_eq!(draft.env.len(), 1);
    assert_eq!(draft.env[0].value, "second value");
    assert_eq!(draft.cmd, ["echo", "two words", r"C:\raw\path", "a[b]"]);
    let rendered = draft
        .render_checked()
        .unwrap_or_else(|error| panic!("{error}"));
    assert_eq!(CordonfileDraft::parse(&rendered).unwrap_or_default(), draft);
    let display = draft.values(BuilderDirective::Cmd).remove(0);
    let mut edited = valid_draft();
    assert!(edited.push(BuilderDirective::Cmd, &display).is_ok());
    assert_eq!(edited.cmd, draft.cmd);
    for argument in ["", " leading", "trailing ", "a,b", "quoted\"", "'quoted'"] {
        edited.cmd = vec!["echo".to_owned(), argument.to_owned()];
        assert!(edited.render_checked().is_err(), "{argument:?}");
    }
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
