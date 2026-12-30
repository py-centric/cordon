//! Non-destructive 20-point host environment and kernel capability checks (`cordon doctor`).

use super::apparmor::{confinement_doctor_detail, kernel_apparmor_enabled, trusted_aa_exec};
use super::gates::{AGENT_NETNS, L7_PROXY_ADDR, l7_proxy_ready, netns_readiness};
use super::policy::find_binary_on_path;
use crate::domain::{DoctorCheck, DoctorReport};

/// Runs non-destructive host environment and kernel capability checks (`cordon doctor`).
pub fn run_doctor_checks() -> DoctorReport {
    let required_binaries: &[(&str, bool, &str)] = &[
        (
            "bwrap",
            true,
            "Bubblewrap unprivileged mount/PID namespace engine",
        ),
        ("ip", true, "iproute2 network namespace and veth management"),
        (
            "iptables",
            true,
            "Netfilter NAT PREROUTING and UDP 443 QUIC rejection",
        ),
        (
            "aa-status",
            false,
            "AppArmor Mandatory Access Control inspection utility",
        ),
        (
            "mitmproxy",
            false,
            "Layer 7 HTTPS TLS interception and policy engine",
        ),
        ("tshark", false, "Layer 3/4 Wireshark CLI PCAP capture tap"),
        ("rustc", true, "Type-safe Rust compiler toolchain"),
    ];

    let mut checks = Vec::with_capacity(required_binaries.len() + 8);
    for (bin_name, required, desc) in required_binaries {
        if let Some(found) = find_binary_on_path(bin_name) {
            checks.push(DoctorCheck {
                name: (*bin_name).to_owned(),
                passed: true,
                required: *required,
                detail: format!("{desc} ({found})"),
            });
        } else {
            checks.push(DoctorCheck {
                name: (*bin_name).to_owned(),
                passed: false,
                required: *required,
                detail: format!("{desc} (missing on PATH)"),
            });
        }
    }

    let apparmor_enabled = kernel_apparmor_enabled();
    checks.push(DoctorCheck {
        name: "kernel_apparmor_lsm".to_owned(),
        passed: apparmor_enabled,
        required: false,
        detail: if apparmor_enabled {
            "AppArmor LSM kernel module enabled".to_owned()
        } else {
            "/sys/module/apparmor not mounted or disabled in current namespace".to_owned()
        },
    });

    let aa_exec_present = trusted_aa_exec().is_some();
    checks.push(DoctorCheck {
        name: "apparmor_aa_exec".to_owned(),
        passed: aa_exec_present,
        required: apparmor_enabled,
        detail: if aa_exec_present {
            "aa-exec profile transition utility available on PATH".to_owned()
        } else {
            "aa-exec missing on PATH; Gate 2 confinement cannot be attached at spawn".to_owned()
        },
    });

    let (confinement_verified, confinement_detail) = confinement_doctor_detail();
    checks.push(DoctorCheck {
        name: "apparmor_confinement".to_owned(),
        passed: confinement_verified,
        required: apparmor_enabled,
        detail: confinement_detail,
    });

    let netns_probe = netns_readiness(AGENT_NETNS);
    let netns_ready = netns_probe.is_ok();
    checks.push(DoctorCheck {
        name: "agent_net_netns".to_owned(),
        passed: netns_ready,
        required: false,
        detail: match netns_probe {
            Ok(()) => format!("{AGENT_NETNS} netns entry verified; host veth-host has 10.200.1.1/24"),
            Err(reason) => format!(
                "Gate 1 unavailable: {reason}; launches fail closed to --unshare-net; repair with 'task deploy:network'"
            ),
        },
    });

    let l7_ready = l7_proxy_ready();
    checks.push(DoctorCheck {
        name: "l7_proxy_ready".to_owned(),
        passed: l7_ready,
        required: false,
        detail: if l7_ready {
            format!("Gate 5 L7 proxy is reachable at {L7_PROXY_ADDR}")
        } else {
            format!(
                "Gate 5 L7 proxy is not reachable at {L7_PROXY_ADDR}; inspected/allowlist profiles fail closed to airgap until 'cordon-l7.service' is running"
            )
        },
    });

    let full_five_gate_ready = netns_ready && l7_ready && confinement_verified;
    checks.push(DoctorCheck {
        name: "full_five_gate_ready".to_owned(),
        passed: full_five_gate_ready,
        required: false,
        detail: if full_five_gate_ready {
            "Gates 1-5 are ready for live inspected launches".to_owned()
        } else {
            format!(
                "Gates 1-5 are not all ready (netns={netns_ready}, l7={l7_ready}, apparmor={confinement_verified}); inspected launches fall back to the fail-closed airgap"
            )
        },
    });

    let tiocsti_disabled = std::fs::read_to_string("/proc/sys/dev/tty/legacy_tiocsti")
        .map_or(true, |v| v.trim() == "0");
    checks.push(DoctorCheck {
        name: "kernel_tiocsti_disabled".to_owned(),
        passed: tiocsti_disabled,
        required: false,
        detail: if tiocsti_disabled {
            "TTY TIOCSTI ioctl disabled in kernel and isolated via bwrap --new-session".to_owned()
        } else {
            "legacy_tiocsti=1 on host; mitigated via bwrap --new-session setsid() isolation"
                .to_owned()
        },
    });

    checks.extend(crate::microvm::microvm_doctor_checks(find_binary_on_path));

    let healthy = checks.iter().filter(|c| c.required).all(|c| c.passed);
    let platform_summary = format!(
        "{}-{} (rust-cordon v{})",
        std::env::consts::OS,
        std::env::consts::ARCH,
        env!("CARGO_PKG_VERSION")
    );

    DoctorReport {
        healthy,
        platform_summary,
        checks,
    }
}
