//! Production sandbox use-case acceptance tests (AC1..AC3) for the Cordon coding-harness sandbox.
//!
//! Covers harness config validation, dynamic RO/RW mount compilation with `.git` protection and
//! `--tmpfs` mask ordering (CH-02), and CH-01 fail-closed path rejection. AC4..AC5 live in
//! `use_case_scenarios_policy.rs`.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use cordon::config::{CordonEnvironmentConfig, expand_tilde};
use cordon::error::CordonError;
use cordon::sandbox::is_unsafe_writable_path;

const CONFIG_PATH: &str = "configs/coding-harness.cordon.toml";

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

fn load_harness_config() -> CordonEnvironmentConfig {
    CordonEnvironmentConfig::from_file(&repo_root().join(CONFIG_PATH))
        .unwrap_or_else(|e| panic!("failed to load {CONFIG_PATH}: {e}"))
}

fn make_temp_dir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("cordon-use-case-{tag}-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap_or_else(|e| panic!("failed to create {tag} dir: {e}"));
    dir
}

fn expect_unsafe_workspace_mount(
    result: Result<
        (
            cordon::domain::CordonProfile,
            cordon::domain::SandboxLaunchPlan,
        ),
        CordonError,
    >,
) {
    match result {
        Err(CordonError::UnsafeWorkspaceMount { .. }) => {}
        Ok((_profile, plan)) => panic!("expected UnsafeWorkspaceMount, got plan {plan:?}"),
        Err(other) => panic!("expected UnsafeWorkspaceMount, got {other:?}"),
    }
}

fn assert_argv_triplet(argv: &[String], flag: &str, src: &str, dst: &str) {
    assert!(
        argv.windows(3)
            .any(|w| w[0] == flag && w[1] == src && w[2] == dst),
        "argv missing triplet {flag} {src} {dst}\nargv: {argv:?}"
    );
}

fn first_position(argv: &[String], token: &str) -> usize {
    argv.iter().position(|a| a == token).unwrap_or(argv.len())
}

fn triplet_positions(argv: &[String], flag: &str, target: &str) -> Vec<usize> {
    argv.windows(2)
        .enumerate()
        .filter_map(|(i, w)| (w[0] == flag && w[1] == target).then_some(i))
        .collect()
}

// AC1: loading and validating configs/coding-harness.cordon.toml for opencode and pi harnesses.
#[test]
fn ac1_load_and_validate_coding_harness_config_for_opencode_and_pi() {
    let config = load_harness_config();

    assert_eq!(config.name, "coding-harness");
    assert_eq!(config.base_profile, "ai-agent");
    assert_eq!(config.command, vec!["opencode".to_owned()]);
    assert_eq!(config.protect_git_dir, Some(true));
    assert!(config.enable_build_scratch.unwrap_or(false));
    assert!(
        config.allowed_binaries.contains(&"opencode".to_owned()),
        "opencode must be an exposed host binary"
    );
    assert!(
        config.allowed_binaries.contains(&"pi".to_owned()),
        "pi must be an exposed host binary"
    );
    assert!(config.command_groups.contains(&"coreutils".to_owned()));
    assert!(config.command_groups.contains(&"vcs-git".to_owned()));
    assert!(config.ro_binds.contains(&expand_tilde("~/.nix-profile")));
    assert!(
        config
            .rw_binds
            .contains(&expand_tilde("~/.config/opencode"))
    );
    assert!(
        config
            .allowed_domains
            .contains(&"api.openai.com".to_owned())
    );
    assert!(
        config
            .allowed_domains
            .contains(&"api.anthropic.com".to_owned())
    );
    assert!(config.allowed_domains.contains(&"crates.io".to_owned()));
    assert!(
        config
            .allowed_domains
            .contains(&"registry.npmjs.org".to_owned())
    );
    assert_eq!(config.denied_domains, Vec::<String>::new());

    let workspace = std::env::current_dir().unwrap_or_else(|e| panic!("current_dir: {e}"));
    let empty_env = BTreeMap::new();

    // Default opencode entrypoint compiles into a launch plan from this config.
    let (_profile, plan) = config
        .compile_plan(
            Some(&workspace),
            &["opencode".to_owned()],
            &[],
            &[],
            &[],
            &empty_env,
        )
        .unwrap_or_else(|e| panic!("opencode plan: {e}"));
    assert_eq!(plan.profile_name, "ai-agent");
    assert!(plan.full_argv.iter().any(|arg| arg == "opencode"));

    // CLI command override switches the same config to the pi coding harness.
    let (_profile, plan) = config
        .compile_plan(
            Some(&workspace),
            &["pi".to_owned(), "--version".to_owned()],
            &[],
            &[],
            &[],
            &empty_env,
        )
        .unwrap_or_else(|e| panic!("pi plan: {e}"));
    assert!(plan.full_argv.iter().any(|arg| arg == "pi"));
    assert!(plan.full_argv.iter().any(|arg| arg == "--version"));

    // The L7 runtime policy resolves from the same config with allowed LLM and registry domains.
    let policy = config
        .resolve_effective_policy()
        .unwrap_or_else(|e| panic!("effective policy: {e}"));
    assert!(
        policy
            .allowed_domains
            .contains(&"api.openai.com".to_owned())
    );
    assert!(policy.allowed_domains.contains(&"crates.io".to_owned()));
    assert!(
        policy
            .allowed_domains
            .contains(&"registry.npmjs.org".to_owned())
    );
}

// AC2: compiling a launch plan with dynamic RO and RW extra folder mounts, verifying RO .git
// protection plus --tmpfs mask ordering (CH-02).
#[test]
fn ac2_compile_plan_with_dynamic_mounts_git_protection_and_mask_ordering() {
    let mut config = load_harness_config();

    let ws = make_temp_dir("ac2-ws");
    std::fs::create_dir_all(ws.join(".git")).unwrap_or_else(|e| panic!("create ws/.git: {e}"));
    let read_only_dir = make_temp_dir("ac2-ro");
    std::fs::write(read_only_dir.join("docs.md"), "# docs")
        .unwrap_or_else(|e| panic!("write docs: {e}"));
    let read_write_dir = make_temp_dir("ac2-rw");
    std::fs::write(read_write_dir.join("out.txt"), "").unwrap_or_else(|e| panic!("write out: {e}"));
    let mask_dir = make_temp_dir("ac2-mask");
    config
        .masked_dirs
        .push(mask_dir.to_string_lossy().into_owned());

    let ws_path = ws.to_string_lossy().into_owned();
    let ws_git_path = ws.join(".git").to_string_lossy().into_owned();
    let read_only_path = read_only_dir.to_string_lossy().into_owned();
    let read_write_path = read_write_dir.to_string_lossy().into_owned();
    let mask_path = mask_dir.to_string_lossy().into_owned();
    let empty_env = BTreeMap::new();

    let (_profile, plan) = config
        .compile_plan(
            Some(Path::new(&ws_path)),
            &["opencode".to_owned()],
            std::slice::from_ref(&read_only_path),
            std::slice::from_ref(&read_write_path),
            &[],
            &empty_env,
        )
        .unwrap_or_else(|e| panic!("launch plan: {e}"));

    let argv = &plan.bwrap_argv;

    assert_argv_triplet(argv, "--ro-bind-try", &ws_git_path, &ws_git_path);
    assert_argv_triplet(argv, "--ro-bind", &read_only_path, &read_only_path);
    assert_argv_triplet(argv, "--bind", &read_write_path, &read_write_path);

    let chdir_pos = first_position(argv, "--chdir");
    assert!(
        chdir_pos < argv.len(),
        "missing --chdir tail in launch plan"
    );
    let mask_positions = triplet_positions(argv, "--tmpfs", &mask_path);
    assert!(
        !mask_positions.is_empty(),
        "MASK_DIR tmpfs overlays must be emitted in the plan"
    );
    assert!(
        mask_positions.iter().all(|&pos| pos < chdir_pos),
        "tmpfs mask overlays must precede the --chdir tail: {mask_positions:?} vs chdir {chdir_pos}"
    );
    let bind_positions = triplet_positions(argv, "--bind", &read_write_path);
    assert!(
        !bind_positions.is_empty(),
        "writable --bind mount must be emitted"
    );
    let first_mask = mask_positions.iter().copied().min().unwrap_or(usize::MAX);
    assert!(
        bind_positions.iter().all(|&pos| pos < first_mask),
        "writable mounts must precede tmpfs mask overlays so masks cannot be re-exposed (CH-02)"
    );
}

// AC3: CH-01 fail-closed rejection of unsafe writable host roots (`/`, `/etc`, `$HOME/.ssh`).
#[test]
fn ac3_ch01_fail_closed_rejects_unsafe_writable_host_roots() {
    let config = load_harness_config();
    let home = std::env::var("HOME").unwrap_or_else(|_| "/root".to_owned());
    let canonical_home = std::env::var("HOME")
        .ok()
        .and_then(|h| cordon::domain::CanonicalPath::resolve(&h).ok());

    assert!(is_unsafe_writable_path("/", canonical_home.as_ref()));
    assert!(is_unsafe_writable_path("/etc", canonical_home.as_ref()));
    assert!(is_unsafe_writable_path(
        "/etc/cron.d",
        canonical_home.as_ref()
    ));
    let ssh = format!("{home}/.ssh");
    assert!(is_unsafe_writable_path(&ssh, canonical_home.as_ref()));
    assert!(!is_unsafe_writable_path(
        "/srv/work",
        canonical_home.as_ref()
    ));
    assert!(!is_unsafe_writable_path(
        &format!("{home}/.cache"),
        canonical_home.as_ref()
    ));

    let ws = std::env::current_dir().unwrap_or_else(|e| panic!("current_dir: {e}"));
    let empty_env = BTreeMap::new();
    expect_unsafe_workspace_mount(config.compile_plan(
        Some(Path::new("/")),
        &["true".to_owned()],
        &[],
        &[],
        &[],
        &empty_env,
    ));
    expect_unsafe_workspace_mount(config.compile_plan(
        Some(&ws),
        &["true".to_owned()],
        &[],
        &["/etc".to_owned()],
        &[],
        &empty_env,
    ));
    expect_unsafe_workspace_mount(config.compile_plan(
        Some(&ws),
        &["true".to_owned()],
        &[],
        &[ssh],
        &[],
        &empty_env,
    ));
    let tmp = make_temp_dir("ac3-safe");
    let tmp_str = tmp.to_string_lossy().into_owned();
    let (_profile, _plan) = config
        .compile_plan(
            Some(&ws),
            &["true".to_owned()],
            &[],
            &[tmp_str],
            &[],
            &empty_env,
        )
        .unwrap_or_else(|e| panic!("safe writable mount: {e}"));
}
