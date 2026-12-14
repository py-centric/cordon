//! Production sandbox use-case acceptance tests (AC4..AC5) for the Cordon coding-harness sandbox.
//!
//! Covers CH-08 L7 egress URL policy evaluation and AppArmor 4.0 MAC rendering + DSL injection
//! fail-closure.

use std::collections::BTreeMap;
use std::path::PathBuf;

use cordon::apparmor::{
    render_apparmor_profile, try_render_apparmor_microvm_profile, try_render_apparmor_profile,
    validate_apparmor_entry,
};
use cordon::config::CordonEnvironmentConfig;
use cordon::domain::Verdict;
use cordon::error::CordonError;
use cordon::l7_policy::CordonPolicyEvaluator;

const CONFIG_PATH: &str = "configs/coding-harness.cordon.toml";
const ATTACH_PATH: &str = "/usr/local/bin/cordon";

fn load_harness_config() -> CordonEnvironmentConfig {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join(CONFIG_PATH);
    CordonEnvironmentConfig::from_file(&path)
        .unwrap_or_else(|e| panic!("failed to load {CONFIG_PATH}: {e}"))
}

// AC4: CH-08 L7 egress URL evaluation permitting allowed LLM/registry domains and blocking
// denied/DoH/IP-literal targets.
#[test]
fn ac4_ch08_l7_egress_allows_llm_and_registry_blocks_denied_doh_and_ip_literal() {
    let config = load_harness_config();
    let mut profile = config
        .build_profile()
        .unwrap_or_else(|e| panic!("build_profile: {e}"));
    profile.denied_domains.push("evil.example.com".to_owned());
    let evaluator = CordonPolicyEvaluator::new(profile);

    for (url, method) in [
        ("https://api.openai.com/v1/chat/completions", "POST"),
        ("https://api.anthropic.com/v1/messages", "POST"),
        ("https://api.deepinfra.com/v1/chat", "POST"),
        ("https://crates.io/api/v1/crates", "GET"),
        ("https://registry.npmjs.org/lodash", "GET"),
        ("https://pypi.org/pypi/uv/json", "GET"),
        ("https://api.github.com/user", "GET"),
        ("https://opencode.ai/", "GET"),
    ] {
        let decision = evaluator.evaluate_request(url, method, None);
        assert_eq!(
            decision.verdict,
            Verdict::Allow,
            "expected ALLOW for {method} {url}: {} (rule {})",
            decision.reason,
            decision.matched_rule
        );
    }

    let decision = evaluator.evaluate_request("https://evil.example.com/exfil", "GET", None);
    assert_eq!(decision.verdict, Verdict::Block);
    assert!(
        decision.matched_rule.starts_with("DENY_DOMAIN"),
        "unexpected rule for denied domain: {}",
        decision.matched_rule
    );

    for url in [
        "https://attacker.example.invalid/",
        "https://1.2.3.4/scan",
        "https://[::1]:443/",
    ] {
        let decision = evaluator.evaluate_request(url, "GET", None);
        assert_eq!(
            decision.verdict,
            Verdict::Block,
            "expected BLOCK for {url}: {} (rule {})",
            decision.reason,
            decision.matched_rule
        );
        assert_eq!(
            decision.matched_rule, "ALLOWLIST_MISS",
            "unexpected rule for {url}"
        );
    }

    let mut doh_headers = BTreeMap::new();
    doh_headers.insert("accept".to_owned(), "application/dns-message".to_owned());
    for url in [
        "https://dns.google/dns-query",
        "https://cloudflare-dns.com/dns-query",
    ] {
        let decision = evaluator.evaluate_flow(url, "POST", None, false, &doh_headers);
        assert_eq!(
            decision.verdict,
            Verdict::Block,
            "expected BLOCK for DoH target {url}: {} (rule {})",
            decision.reason,
            decision.matched_rule
        );
        assert_eq!(
            decision.matched_rule, "DOH_RESOLVER_BLOCK",
            "unexpected rule for {url}"
        );
    }

    let decision = evaluator.evaluate_request("https://crates.io/api/v1/crates", "PUT", None);
    assert_eq!(decision.verdict, Verdict::Block);
    assert_eq!(decision.matched_rule, "UNAUTHORIZED_MUTATING_METHOD");
}

// AC5: AppArmor 4.0 profile rendering and DSL injection rejection.
#[test]
fn ac5_apparmor_profile_rendering_and_dsl_injection_rejection() {
    let config = load_harness_config();
    let profile = config
        .build_profile()
        .unwrap_or_else(|e| panic!("build_profile: {e}"));

    let rendered = try_render_apparmor_profile(&profile, ATTACH_PATH)
        .unwrap_or_else(|e| panic!("apparmor render: {e}"));
    assert!(rendered.contains("abi <abi/4.0>"));
    assert!(rendered.contains("profile cordon_ai_agent"));
    assert!(rendered.contains("userns,"));
    assert!(rendered.contains("mount,"));
    assert!(rendered.contains("/usr/bin/bwrap ix,"));
    assert!(rendered.contains("deny /usr/bin/curl x,"));
    assert!(rendered.contains("deny @{HOME}/.ssh/** rwlkmx,"));
    assert!(rendered.contains("deny /run/docker.sock rwlkmx,"));

    let microvm = try_render_apparmor_microvm_profile(&profile, ATTACH_PATH)
        .unwrap_or_else(|e| panic!("microvm render: {e}"));
    assert!(microvm.contains("/dev/kvm rw,"));
    assert!(rendered.contains("deny /dev/kvm rw,"));

    let mut bad_profile = profile.clone();
    bad_profile.name = "cordon;rm -rf /".to_owned();
    let fail_closed = render_apparmor_profile(&bad_profile, ATTACH_PATH);
    assert!(fail_closed.contains("fail-closed"));
    assert!(!fail_closed.contains("cordon_coding_harness"));

    match try_render_apparmor_profile(&bad_profile, ATTACH_PATH) {
        Err(CordonError::InvalidInput(msg)) => assert!(msg.contains("profile name")),
        Ok(profile_text) => panic!("expected injection rejection, got profile: {profile_text}"),
        Err(other) => panic!("expected InvalidInput for injected profile name, got {other:?}"),
    }

    assert!(validate_apparmor_entry("@{HOME}/.ssh/**").is_ok());
    assert!(validate_apparmor_entry("/usr/bin/curl").is_ok());
    assert!(validate_apparmor_entry("/run/user/**/bus").is_ok());
    for bad_entry in [
        "bad;entry",
        "bad\"entry",
        "bad\nentry",
        "bad{entry}",
        "bad,entry",
        "bad entry",
    ] {
        assert!(validate_apparmor_entry(bad_entry).is_err());
    }
}
