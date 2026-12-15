use super::*;
use crate::profiles::get_profile;

#[test]
fn clean_entries_and_home_glob_are_accepted() {
    for entry in [
        "@{HOME}/.ssh/**",
        "/usr/bin/nc",
        "/usr/bin/nc*",
        "/opt/[ab]/tool",
        "/usr/local/bin/agent-shell",
    ] {
        assert!(
            validate_apparmor_entry(entry).is_ok(),
            "expected '{entry}' to validate"
        );
    }
}

#[test]
fn hostile_entries_are_rejected() {
    for hostile in [
        "deny } x,",
        "foo\" bar",
        "foo,bar",
        "foo\nbar",
        "foo\rbar",
        "foo bar",
        "/tmp/x} y",
        "@{EVIL}/x",
    ] {
        assert!(
            matches!(
                validate_apparmor_entry(hostile),
                Err(CordonError::InvalidInput(_))
            ),
            "expected rejection for '{hostile}'"
        );
    }
}

#[test]
fn try_render_rejects_hostile_profile_entries() {
    let Ok(mut profile) = get_profile("ai-agent") else {
        panic!("ai-agent profile missing");
    };
    let baseline =
        try_render_apparmor_profile(&profile, "/usr/local/bin/agent-shell").unwrap_or_default();
    assert!(baseline.contains("deny /run/dbus/** rwlkmx,"));
    assert!(baseline.contains("deny /run/docker.sock rwlkmx,"));

    profile
        .denied_binaries
        .push("evil } x,\ndeny /pwn rw".to_owned());
    assert!(matches!(
        try_render_apparmor_profile(&profile, "/usr/local/bin/agent-shell"),
        Err(CordonError::InvalidInput(_))
    ));

    let Ok(mut protected_profile) = get_profile("ai-agent") else {
        panic!("ai-agent profile missing");
    };
    protected_profile
        .protected_paths
        .push("@{HOME}/.ssh/** rwlkmx,\n  / pwn".to_owned());
    assert!(matches!(
        try_render_apparmor_profile(&protected_profile, "/usr/local/bin/agent-shell"),
        Err(CordonError::InvalidInput(_))
    ));

    let Ok(clean) = get_profile("ai-agent") else {
        panic!("ai-agent profile missing");
    };
    assert!(matches!(
        try_render_apparmor_profile(&clean, "/usr/bin/evil\" wkl,\n  / pwn"),
        Err(CordonError::InvalidInput(_))
    ));
}

#[test]
fn infallible_render_fails_closed_without_injecting_dsl() {
    let Ok(mut profile) = get_profile("ai-agent") else {
        panic!("ai-agent profile missing");
    };
    let hostile = "evil } x,".to_owned();
    profile.denied_binaries.push(hostile.clone());
    let rendered = render_apparmor_profile(&profile, "/usr/local/bin/agent-shell");
    assert!(!rendered.contains(&hostile), "hostile DSL must not leak");
    assert!(rendered.contains("deny /** rwlkmx,"));
    assert!(rendered.contains("profile cordon_invalid"));
}

#[test]
fn microvm_variant_grants_kvm_only_to_the_microvm_profile() {
    let Ok(profile) = crate::profiles::get_profile("untrusted-code") else {
        panic!("profile missing");
    };
    let Ok(base) = try_render_apparmor_profile(&profile, "/usr/bin/bwrap") else {
        panic!("base render failed");
    };
    let Ok(vm) = try_render_apparmor_microvm_profile(&profile, "/usr/bin/bwrap") else {
        panic!("microvm render failed");
    };
    assert!(base.contains("profile cordon_untrusted_code /usr/bin/bwrap"));
    assert!(base.contains("  deny /dev/kvm rw,"));
    assert!(!base.contains("  /dev/kvm rw,"));
    assert!(vm.contains("profile cordon_untrusted_code_microvm /usr/bin/bwrap"));
    assert!(vm.contains("  /dev/kvm rw,"));
    assert!(vm.contains("  /dev/net/tun rw,"));
    assert!(!vm.contains("deny /dev/kvm"));
    assert!(
        vm.contains("  deny capability net_admin,"),
        "persistent user taps need no CAP_NET_ADMIN"
    );
    assert!(vm.contains("  deny capability sys_admin,"));
}

#[test]
fn gui_profile_grants_only_gui_socket_and_dri_access() -> anyhow::Result<()> {
    let gui = get_profile("gui-desktop")?;
    let airgapped = get_profile("airgapped")?;
    let gui_policy = try_render_apparmor_profile(&gui, "/usr/bin/bwrap")?;
    let air_policy = try_render_apparmor_profile(&airgapped, "/usr/bin/bwrap")?;
    assert!(gui_policy.contains("  /run/user/*/wayland-* rw,"));
    assert!(gui_policy.contains("  /dev/dri/** rw,"));
    assert!(!air_policy.contains("/dev/dri/** rw,"));
    assert!(!air_policy.contains("wayland-* rw,"));
    let gui_vm = try_render_apparmor_microvm_profile(&gui, "/usr/bin/bwrap")?;
    assert!(
        !gui_vm.contains("  /dev/dri/** rw,"),
        "MicroVM profiles must not grant GPU passthrough"
    );
    Ok(())
}

#[test]
fn apparmor_compiler_trait_and_fail_closed_fallback() -> anyhow::Result<()> {
    let mut profile = get_profile("airgapped")?;
    let rendered = AppArmorProfileCompiler.render_apparmor_profile(&profile, "/usr/bin/bwrap");
    assert!(rendered.contains("profile cordon_airgapped"));

    // Invalid attach_path triggers FAIL_CLOSED_PROFILE in render_apparmor_profile
    profile.protected_paths.push("/bad\npath".to_owned());
    let fallback = render_apparmor_profile(&profile, "/usr/bin/bwrap");
    assert!(fallback.contains("deny /** rwlkmx"));
    Ok(())
}
