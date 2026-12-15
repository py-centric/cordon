use std::os::unix::process::ExitStatusExt;
use std::path::Path;

use super::*;
use crate::sandbox::{compile_launch_plan, prepare_live_execution_argv};

fn command_output(code: i32, stdout: &str, stderr: &str) -> std::process::Output {
    std::process::Output {
        status: std::process::ExitStatus::from_raw(code << 8),
        stdout: stdout.as_bytes().to_vec(),
        stderr: stderr.as_bytes().to_vec(),
    }
}

#[test]
fn namespace_placeholder_cannot_pass_gate1_readiness() {
    let mut probes = 0;
    let result = probe_netns_with("agent-net", |args| {
        probes += 1;
        assert_eq!(args, ["netns", "exec", "agent-net", "/bin/true"]);
        Ok(command_output(
            1,
            "",
            "setting the network namespace failed: Invalid argument",
        ))
    });
    assert_eq!(probes, 1, "failed namespace entry must stop the probe");
    assert!(
        result
            .err()
            .is_some_and(|error| error.contains("Invalid argument"))
    );
}

#[test]
fn namespace_and_host_veth_are_both_required() {
    let mut probes = 0;
    let result = probe_netns_with("agent-net", |_| {
        probes += 1;
        if probes == 1 {
            Ok(command_output(0, "", ""))
        } else {
            Ok(command_output(1, "", "Device veth-host does not exist"))
        }
    });
    assert_eq!(probes, 2);
    assert!(
        result
            .err()
            .is_some_and(|error| error.contains("veth-host"))
    );
}

#[test]
fn host_veth_must_be_up_with_the_canonical_ipv4_prefix() {
    let good = serde_json::json!([{
        "ifname": "veth-host",
        "flags": ["BROADCAST", "UP"],
        "addr_info": [{"family": "inet", "local": "10.200.1.1", "prefixlen": 24}]
    }]);
    assert!(host_veth_has_address(good.to_string().as_bytes()));
    for bad in [
        serde_json::json!([]),
        serde_json::json!([{"ifname":"veth-host","flags":[],"addr_info":[]}]),
        serde_json::json!([{
            "ifname":"veth-host", "flags":["UP"],
            "addr_info":[{"family":"inet","local":"127.0.0.1","prefixlen":24}]
        }]),
        serde_json::json!([{
            "ifname":"veth-host", "flags":["UP"],
            "addr_info":[{"family":"inet","local":"10.200.1.1","prefixlen":32}]
        }]),
        serde_json::json!([{
            "ifname":"other", "flags":["UP"],
            "addr_info":[{"family":"inet","local":"10.200.1.1","prefixlen":24}]
        }]),
    ] {
        assert!(!host_veth_has_address(bad.to_string().as_bytes()));
    }
    assert!(!host_veth_has_address(b"invalid JSON"));
}

#[test]
fn effective_gates_do_not_claim_netns_or_l7_when_forced_offline() -> anyhow::Result<()> {
    let profile = crate::profiles::get_profile("ai-agent")?;
    let plan = compile_launch_plan(&profile, Path::new("."), &["true".to_owned()], &[], &[])?;

    let offline = effective_gates_applied(&plan, true, false);
    assert!(
        offline
            .iter()
            .any(|gate| gate.starts_with("Gate 1:") && gate.contains("unshare-net"))
    );
    assert!(
        offline
            .iter()
            .any(|gate| gate.starts_with("Gate 5:") && gate.contains("not active"))
    );

    let direct = effective_gates_applied(&plan, false, true);
    assert!(
        direct
            .iter()
            .any(|gate| gate.starts_with("Gate 1:") && gate.contains("Direct"))
    );
    assert!(
        direct
            .iter()
            .any(|gate| gate.starts_with("Gate 5:") && gate.contains("not active"))
    );
    Ok(())
}

#[test]
fn dry_run_plan_reflects_adapted_live_argv() -> anyhow::Result<()> {
    let profile = crate::profiles::get_profile("ai-agent")?;
    let mut plan = compile_launch_plan(&profile, Path::new("."), &["true".to_owned()], &[], &[])?;
    let (live_argv, _) = prepare_live_execution_argv(&plan, true, false);
    apply_live_argv(&mut plan, &live_argv);
    assert_eq!(plan.full_argv, live_argv);
    assert_eq!(plan.bwrap_argv.first().map(String::as_str), Some("bwrap"));
    assert_eq!(plan.netns_exec_argv, Vec::<String>::new());
    assert!(plan.bwrap_argv.iter().any(|arg| arg == "--unshare-net"));
    Ok(())
}

#[test]
fn effective_gates_for_airgap_have_no_l7_claim() -> anyhow::Result<()> {
    let profile = crate::profiles::get_profile("airgapped")?;
    let plan = compile_launch_plan(&profile, Path::new("."), &["true".to_owned()], &[], &[])?;
    let gates = effective_gates_applied(&plan, true, false);
    assert!(
        gates
            .iter()
            .any(|gate| gate.starts_with("Gate 1:") && gate.contains("unshare-net"))
    );
    assert!(!gates.iter().any(|gate| gate.starts_with("Gate 5:")));
    Ok(())
}

#[test]
fn workload_tail_cannot_disable_home_masking() {
    let argv: Vec<String> = [
        "bwrap",
        "--tmpfs",
        "/tmp",
        "--chdir",
        "/work",
        "--",
        "/bin/echo",
        "--tmpfs",
        "/home/tester",
    ]
    .into_iter()
    .map(str::to_owned)
    .collect();
    assert!(!crate::sandbox::runtime::has_home_tmpfs_before_tail(
        &argv,
        "/home/tester"
    ));
    let masked: Vec<String> = [
        "bwrap",
        "--tmpfs",
        "/home/tester",
        "--chdir",
        "/work",
        "--",
        "/bin/true",
    ]
    .into_iter()
    .map(str::to_owned)
    .collect();
    assert!(crate::sandbox::runtime::has_home_tmpfs_before_tail(
        &masked,
        "/home/tester"
    ));
}
