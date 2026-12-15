//! Effective Gate 1/5 readiness and live-plan reconciliation.
//!
//! The compiled plan describes requested gates. These helpers reconcile them
//! with netns and L7 readiness so dry-run and attestation never claim Gate 1 or
//! Gate 5 when the runtime will fall back to the airgap.

use std::net::{TcpStream, ToSocketAddrs};
use std::os::unix::fs::MetadataExt;
use std::process::Stdio;
use std::time::Duration;

use crate::domain::{NetworkMode, SandboxLaunchPlan};

/// Canonical Gate 1 network namespace name.
pub const AGENT_NETNS: &str = "agent-net";
/// Canonical Gate 5 L7 proxy listener.
pub const L7_PROXY_ADDR: &str = "10.200.1.1:8080";

fn is_netns_usable(netns_name: &str) -> bool {
    netns_readiness(netns_name).is_ok()
}

pub(super) fn netns_readiness(netns_name: &str) -> Result<(), String> {
    let is_root = std::fs::metadata("/proc/self").is_ok_and(|m| m.uid() == 0);
    if !is_root {
        return Err("current user cannot enter host netns; root/CAP_SYS_ADMIN required".to_owned());
    }
    probe_netns_with(netns_name, |args| {
        let args = args.iter().map(|arg| (*arg).to_owned()).collect::<Vec<_>>();
        super::env::sanitized_command("ip", &args)
            .stdin(Stdio::null())
            .output()
    })
}

fn probe_netns_with(
    netns_name: &str,
    mut run: impl FnMut(&[&str]) -> std::io::Result<std::process::Output>,
) -> Result<(), String> {
    // An ip-netns placeholder file is not evidence of a living namespace.
    // Exercise the same setns/mount path as a live launch, without a workload.
    let enter = run(&["netns", "exec", netns_name, "/bin/true"])
        .map_err(|error| format!("cannot probe netns '{netns_name}': {error}"))?;
    if !enter.status.success() {
        return Err(format!(
            "netns '{netns_name}' cannot be entered: {}",
            String::from_utf8_lossy(&enter.stderr).trim()
        ));
    }
    let host_link = run(&["-j", "-4", "address", "show", "dev", "veth-host"])
        .map_err(|error| format!("cannot inspect host veth: {error}"))?;
    if !host_link.status.success() || !host_veth_has_address(&host_link.stdout) {
        return Err(
            "veth-host is missing, down, or lacks 10.200.1.1/24 in the host network namespace"
                .to_owned(),
        );
    }
    Ok(())
}

fn host_veth_has_address(raw: &[u8]) -> bool {
    let Ok(serde_json::Value::Array(links)) = serde_json::from_slice(raw) else {
        return false;
    };
    links.iter().any(|link| {
        link["ifname"] == "veth-host"
            && link["flags"]
                .as_array()
                .is_some_and(|flags| flags.iter().any(|flag| flag == "UP"))
            && link["addr_info"].as_array().is_some_and(|addresses| {
                addresses.iter().any(|address| {
                    address["family"] == "inet"
                        && address["local"] == "10.200.1.1"
                        && address["prefixlen"] == 24
                })
            })
    })
}

/// Returns `true` when the current process can execute inside the named netns.
#[must_use]
pub fn netns_usable(netns_name: &str) -> bool {
    is_netns_usable(netns_name)
}

/// Returns `true` when the canonical L7 proxy accepts TCP connections.
#[must_use]
pub fn l7_proxy_ready() -> bool {
    let Ok(addresses) = L7_PROXY_ADDR.to_socket_addrs() else {
        return false;
    };
    addresses
        .into_iter()
        .any(|address| TcpStream::connect_timeout(&address, Duration::from_millis(150)).is_ok())
}

pub(super) fn select_netns(
    plan: &SandboxLaunchPlan,
    force_offline: bool,
    force_host_net: bool,
) -> (bool, Option<String>) {
    if force_offline || force_host_net || plan.netns_exec_argv.len() < 4 {
        return (false, None);
    }
    let netns_name = &plan.netns_exec_argv[3];
    if is_netns_usable(netns_name) {
        (true, None)
    } else {
        (
            false,
            Some(format!(
                "netns '{netns_name}' not active or running unprivileged; failing closed to --unshare-net loopback airgap (Gates 3-4 active; Gate 2 attachment depends on a loaded AppArmor profile; Gate 5 L7 inspection is not active; pass --host-net for direct host networking or run 'sudo deploy/net/setup-sandbox-net.sh' for Gate 1/5 netns)"
            )),
        )
    }
}

/// Rewrites a plan so its JSON reflects the argv that will actually execute.
///
/// Used by dry-run output after network and filesystem adaptation. The compiled
/// plan remains available through `inspect-cmd`.
pub fn apply_live_argv(plan: &mut SandboxLaunchPlan, live_argv: &[String]) {
    if let Some(bwrap_pos) = live_argv.iter().position(|arg| arg == "bwrap") {
        plan.netns_exec_argv = live_argv[..bwrap_pos].to_vec();
        plan.bwrap_argv = live_argv[bwrap_pos..].to_vec();
    } else {
        plan.netns_exec_argv.clear();
        plan.bwrap_argv = live_argv.to_vec();
    }
    plan.full_argv = live_argv.to_vec();
}

/// Returns the gates that the live launch will actually apply on this host.
#[must_use]
pub fn effective_gates_applied(
    plan: &SandboxLaunchPlan,
    force_offline: bool,
    force_host_net: bool,
) -> Vec<String> {
    let (use_netns, _) = select_netns(plan, force_offline, force_host_net);
    let inspected = matches!(
        plan.network_mode,
        NetworkMode::Inspected | NetworkMode::AllowlistOnly
    );
    let l7_ready = inspected && l7_proxy_ready();
    let mut gates = plan.gates_applied.clone();

    for gate in &mut gates {
        if gate.starts_with("Gate 1:") {
            let current = gate.clone();
            *gate = if use_netns {
                current
            } else if force_offline {
                "Gate 1: bwrap --unshare-net (Loopback Airgap, offline requested)".to_owned()
            } else if force_host_net {
                "Gate 1: Host Network Namespace (Direct, requested)".to_owned()
            } else if plan.network_mode == NetworkMode::None {
                "Gate 1: bwrap --unshare-net (Loopback Airgap)".to_owned()
            } else {
                "Gate 1: bwrap --unshare-net (Loopback Airgap; netns unavailable)".to_owned()
            };
        } else if gate.starts_with("Gate 5:") {
            let current = gate.clone();
            *gate = if use_netns && l7_ready {
                current
            } else {
                "Gate 5: not active (netns/L7 inspection unavailable; fail-closed airgap)"
                    .to_owned()
            };
        }
    }

    if inspected && !gates.iter().any(|gate| gate.starts_with("Gate 5:")) {
        gates.push(
            "Gate 5: not active (netns/L7 inspection unavailable; fail-closed airgap)".to_owned(),
        );
    }
    gates
}

#[cfg(test)]
#[path = "gates_tests.rs"]
mod tests;
