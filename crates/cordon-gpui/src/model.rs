#![forbid(unsafe_code)]
//! Domain model for Cordon GPUI: 5-Gate Policy Inspector, 6-Profile Launcher,
//! L3-L7 Egress Rule Evaluator, and JSON Audit Export.

use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

/// Canonical Cordon 5-gate Linux confinement layers.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct GatePolicy {
    pub id: String,
    pub number: u8,
    pub name: String,
    pub mechanism: String,
    pub summary: String,
    pub enabled: bool,
    pub weight: u8,
}

/// Hardening invariant status (CH-01 through CH-08).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct HardeningCheck {
    pub code: String,
    pub title: String,
    pub enforced: bool,
}

/// The 6 universal Cordon workload profiles.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
pub enum SandboxProfile {
    Strict,
    Dev,
    Web,
    AiAgent,
    Ci,
    MicroVm,
}

impl SandboxProfile {
    pub const ALL: [SandboxProfile; 6] = [
        SandboxProfile::Strict,
        SandboxProfile::Dev,
        SandboxProfile::Web,
        SandboxProfile::AiAgent,
        SandboxProfile::Ci,
        SandboxProfile::MicroVm,
    ];

    pub fn slug(self) -> &'static str {
        match self {
            Self::Strict => "strict",
            Self::Dev => "dev",
            Self::Web => "web",
            Self::AiAgent => "ai-agent",
            Self::Ci => "ci",
            Self::MicroVm => "microvm",
        }
    }

    pub fn title(self) -> &'static str {
        match self {
            Self::Strict => "Strict (Zero-Net)",
            Self::Dev => "Dev (Build & Tooling)",
            Self::Web => "Web (Browser & API)",
            Self::AiAgent => "AI Agent (Autonomous)",
            Self::Ci => "CI (Ephemeral Runner)",
            Self::MicroVm => "MicroVM (Hardware Isolated)",
        }
    }

    pub fn description(self) -> &'static str {
        match self {
            Self::Strict => "Offline air-gapped execution with RO rootfs and zero egress.",
            Self::Dev => {
                "Workspace RW mount with curated registry egress (crates.io, PyPI, GitHub)."
            }
            Self::Web => "HTTPS-only L7 egress with private RFC1918 and cloud metadata SSRF deny.",
            Self::AiAgent => {
                "Strict prompt-injection blast-radius cap: scoped workspace + API allowlist."
            }
            Self::Ci => {
                "Reproducible build runner with cgroup v2 CPU/RAM/PID caps and audit trail."
            }
            Self::MicroVm => {
                "Fail-closed KVM/Firecracker MicroVM boundary for untrusted multi-tenant code."
            }
        }
    }

    pub fn memory_mib(self) -> u32 {
        match self {
            Self::Strict => 256,
            Self::Dev => 2048,
            Self::Web => 1024,
            Self::AiAgent => 1536,
            Self::Ci => 4096,
            Self::MicroVm => 2048,
        }
    }

    pub fn max_pids(self) -> u32 {
        match self {
            Self::Strict => 32,
            Self::Dev => 256,
            Self::Web => 128,
            Self::AiAgent => 96,
            Self::Ci => 512,
            Self::MicroVm => 256,
        }
    }

    pub fn default_command(self) -> String {
        format!(
            "cordon run --profile {} --mem-mib {} --pids-max {} -- /bin/sh -c 'id && uname -a'",
            self.slug(),
            self.memory_mib(),
            self.max_pids()
        )
    }

    pub fn default_egress_rules(self) -> Vec<EgressRule> {
        let mut rules = vec![
            EgressRule {
                id: "deny-imds".to_string(),
                action: EgressAction::Deny,
                host_pattern: "169.254.169.254".to_string(),
                port: None,
                reason: "Block cloud instance metadata SSRF (CH-05)".to_string(),
            },
            EgressRule {
                id: "deny-rfc1918-10".to_string(),
                action: EgressAction::Deny,
                host_pattern: "10.*".to_string(),
                port: None,
                reason: "Block private RFC1918 10.0.0.0/8 lateral movement".to_string(),
            },
            EgressRule {
                id: "deny-loopback".to_string(),
                action: EgressAction::Deny,
                host_pattern: "127.*".to_string(),
                port: None,
                reason: "Block host loopback escape (CH-03)".to_string(),
            },
        ];

        match self {
            Self::Strict => {}
            Self::Dev | Self::Ci => {
                rules.push(EgressRule {
                    id: "allow-github".to_string(),
                    action: EgressAction::Allow,
                    host_pattern: "*.github.com".to_string(),
                    port: Some(443),
                    reason: "Allow GitHub HTTPS git and API traffic".to_string(),
                });
                rules.push(EgressRule {
                    id: "allow-pypi".to_string(),
                    action: EgressAction::Allow,
                    host_pattern: "pypi.org".to_string(),
                    port: Some(443),
                    reason: "Allow PyPI package index".to_string(),
                });
                rules.push(EgressRule {
                    id: "allow-crates".to_string(),
                    action: EgressAction::Allow,
                    host_pattern: "crates.io".to_string(),
                    port: Some(443),
                    reason: "Allow Cargo crates.io registry".to_string(),
                });
            }
            Self::Web => {
                rules.push(EgressRule {
                    id: "allow-https-github".to_string(),
                    action: EgressAction::Allow,
                    host_pattern: "*.github.com".to_string(),
                    port: Some(443),
                    reason: "Allow approved HTTPS endpoints".to_string(),
                });
                rules.push(EgressRule {
                    id: "allow-mozilla".to_string(),
                    action: EgressAction::Allow,
                    host_pattern: "*.mozilla.org".to_string(),
                    port: Some(443),
                    reason: "Allow web documentation and CA telemetry".to_string(),
                });
            }
            Self::AiAgent => {
                rules.push(EgressRule {
                    id: "allow-github-api".to_string(),
                    action: EgressAction::Allow,
                    host_pattern: "api.github.com".to_string(),
                    port: Some(443),
                    reason: "Allow GitHub REST/GraphQL API only".to_string(),
                });
                rules.push(EgressRule {
                    id: "allow-pypi".to_string(),
                    action: EgressAction::Allow,
                    host_pattern: "pypi.org".to_string(),
                    port: Some(443),
                    reason: "Allow read-only dependency lookup".to_string(),
                });
            }
            Self::MicroVm => {
                rules.push(EgressRule {
                    id: "allow-github-api".to_string(),
                    action: EgressAction::Allow,
                    host_pattern: "api.github.com".to_string(),
                    port: Some(443),
                    reason: "MicroVM vsock proxy allowlisted API".to_string(),
                });
            }
        }
        rules
    }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
pub enum EgressAction {
    Allow,
    Deny,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct EgressRule {
    pub id: String,
    pub action: EgressAction,
    pub host_pattern: String,
    pub port: Option<u16>,
    pub reason: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct EgressEvalResult {
    pub url: String,
    pub host: String,
    pub port: u16,
    pub allowed: bool,
    pub matched_rule: String,
    pub reason: String,
}

/// Structured JSON audit report emitted by `export_audit_json`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CordonAuditReport {
    pub schema_version: String,
    pub generated_unix_secs: u64,
    pub profile: String,
    pub posture_score: u8,
    pub gates: Vec<GatePolicy>,
    pub hardening_checks: Vec<HardeningCheck>,
    pub egress_evaluations: Vec<EgressEvalResult>,
}

/// Default 5-gate policy configuration.
pub fn default_five_gates() -> Vec<GatePolicy> {
    vec![
        GatePolicy {
            id: "gate-1-ns".to_string(),
            number: 1,
            name: "User + Mount Namespace".to_string(),
            mechanism: "bubblewrap (bwrap) unprivileged userns + RO /usr + tmpfs /tmp".to_string(),
            summary: "Isolates filesystem tree, PID namespace, and strips host HOME/env secrets."
                .to_string(),
            enabled: true,
            weight: 25,
        },
        GatePolicy {
            id: "gate-2-apparmor".to_string(),
            number: 2,
            name: "AppArmor 4.0 MAC Profile".to_string(),
            mechanism: "apparmor_parser profile confinement (deny ptrace, mount, raw net)"
                .to_string(),
            summary:
                "Kernel mandatory access control preventing privilege escalation and /proc abuse."
                    .to_string(),
            enabled: true,
            weight: 20,
        },
        GatePolicy {
            id: "gate-3-seccomp".to_string(),
            number: 3,
            name: "Seccomp-BPF Syscall Filter".to_string(),
            mechanism: "Deny io_uring, bpf, userfaultfd, kexec_load, ptrace".to_string(),
            summary: "Blocks high-risk kernel attack surface syscalls inside the sandbox."
                .to_string(),
            enabled: true,
            weight: 20,
        },
        GatePolicy {
            id: "gate-4-netns-l7".to_string(),
            number: 4,
            name: "NetNS + L3-L7 Egress Proxy".to_string(),
            mechanism: "Isolated network namespace with default-deny DNS/HTTP/TLS allowlist"
                .to_string(),
            summary: "Prevents SSRF, cloud IMDS exfiltration, and lateral RFC1918 scanning."
                .to_string(),
            enabled: true,
            weight: 20,
        },
        GatePolicy {
            id: "gate-5-cgroup".to_string(),
            number: 5,
            name: "Cgroup v2 Resource & PID Quota".to_string(),
            mechanism: "systemd-run / cgroup v2 memory.max, cpu.max, pids.max".to_string(),
            summary: "Stops fork bombs, OOM host starvation, and runaway CPU loops.".to_string(),
            enabled: true,
            weight: 15,
        },
    ]
}

/// Default enterprise hardening checklist (CH-01..CH-08).
pub fn default_hardening_checks(gates: &[GatePolicy]) -> Vec<HardeningCheck> {
    let g1 = gates.first().map(|g| g.enabled).unwrap_or(false);
    let g2 = gates.get(1).map(|g| g.enabled).unwrap_or(false);
    let g3 = gates.get(2).map(|g| g.enabled).unwrap_or(false);
    let g4 = gates.get(3).map(|g| g.enabled).unwrap_or(false);
    let g5 = gates.get(4).map(|g| g.enabled).unwrap_or(false);
    vec![
        HardeningCheck {
            code: "CH-01".to_string(),
            title: "Zero host /dev/kvm or raw disk exposure".to_string(),
            enforced: g1,
        },
        HardeningCheck {
            code: "CH-02".to_string(),
            title: "Sanitized environment (no AWS/GCP/SSH keys)".to_string(),
            enforced: g1,
        },
        HardeningCheck {
            code: "CH-03".to_string(),
            title: "Loopback and abstract Unix socket isolation".to_string(),
            enforced: g4,
        },
        HardeningCheck {
            code: "CH-04".to_string(),
            title: "AppArmor 4.0 fail-closed confinement".to_string(),
            enforced: g2,
        },
        HardeningCheck {
            code: "CH-05".to_string(),
            title: "Cloud IMDS (169.254.169.254) SSRF block".to_string(),
            enforced: g4,
        },
        HardeningCheck {
            code: "CH-06".to_string(),
            title: "Seccomp deny io_uring / bpf / userfaultfd".to_string(),
            enforced: g3,
        },
        HardeningCheck {
            code: "CH-07".to_string(),
            title: "Cgroup v2 PIDs + memory hard ceiling".to_string(),
            enforced: g5,
        },
        HardeningCheck {
            code: "CH-08".to_string(),
            title: "Immutable JSON audit log emission".to_string(),
            enforced: true,
        },
    ]
}

/// Compute 0-100 posture score from enabled gates.
pub fn compute_posture_score(gates: &[GatePolicy]) -> u8 {
    let total: u16 = gates
        .iter()
        .filter(|g| g.enabled)
        .map(|g| u16::from(g.weight))
        .sum();
    total.min(100) as u8
}

/// Parse scheme, host, and port from a candidate URL.
pub fn parse_url_host_port(url: &str) -> (String, u16) {
    let trimmed = url.trim();
    let (default_port, rest) = if let Some(r) = trimmed.strip_prefix("https://") {
        (443u16, r)
    } else if let Some(r) = trimmed.strip_prefix("http://") {
        (80u16, r)
    } else {
        (443u16, trimmed)
    };
    let authority = rest.split('/').next().unwrap_or(rest);
    if let Some((h, p)) = authority.rsplit_once(':')
        && let Ok(port) = p.parse::<u16>()
    {
        return (h.to_ascii_lowercase(), port);
    }
    (authority.to_ascii_lowercase(), default_port)
}

fn host_matches(pattern: &str, host: &str) -> bool {
    let pat = pattern.to_ascii_lowercase();
    if let Some(suffix) = pat.strip_prefix("*.") {
        host == suffix || host.ends_with(&format!(".{suffix}"))
    } else if let Some(prefix) = pat.strip_suffix('*') {
        host.starts_with(prefix)
    } else {
        host == pat
    }
}

/// Evaluate a candidate URL against an ordered L3-L7 egress rule list (deny wins, default-deny).
pub fn evaluate_egress_url(
    url: &str,
    rules: &[EgressRule],
    gate4_enabled: bool,
) -> EgressEvalResult {
    let (host, port) = parse_url_host_port(url);
    if !gate4_enabled {
        return EgressEvalResult {
            url: url.to_string(),
            host,
            port,
            allowed: true,
            matched_rule: "gate-4-disabled".to_string(),
            reason: "WARNING: Gate 4 (NetNS/L7 proxy) disabled; egress unrestricted".to_string(),
        };
    }

    // Deny rules take strict precedence.
    for rule in rules.iter().filter(|r| r.action == EgressAction::Deny) {
        let port_ok = rule.port.map(|p| p == port).unwrap_or(true);
        if host_matches(&rule.host_pattern, &host) && port_ok {
            return EgressEvalResult {
                url: url.to_string(),
                host,
                port,
                allowed: false,
                matched_rule: rule.id.clone(),
                reason: rule.reason.clone(),
            };
        }
    }

    for rule in rules.iter().filter(|r| r.action == EgressAction::Allow) {
        let port_ok = rule.port.map(|p| p == port).unwrap_or(true);
        if host_matches(&rule.host_pattern, &host) && port_ok {
            return EgressEvalResult {
                url: url.to_string(),
                host,
                port,
                allowed: true,
                matched_rule: rule.id.clone(),
                reason: rule.reason.clone(),
            };
        }
    }

    EgressEvalResult {
        url: url.to_string(),
        host,
        port,
        allowed: false,
        matched_rule: "default-deny".to_string(),
        reason: "No allowlist rule matched; blocked by Cordon default-deny L7 policy".to_string(),
    }
}

/// Standard enterprise test URLs for interactive L3-L7 evaluation.
pub fn sample_egress_urls() -> Vec<String> {
    vec![
        "https://api.github.com/repos/py-centric/cordon".to_string(),
        "https://pypi.org/simple/".to_string(),
        "http://169.254.169.254/latest/meta-data/iam/security-credentials/".to_string(),
        "http://10.0.0.12:6379/".to_string(),
        "http://127.0.0.1:8095/api/v1/sandboxes".to_string(),
        "https://exfil.untrusted.example/upload".to_string(),
    ]
}

/// Build and serialize a structured JSON audit report to disk.
pub fn export_audit_json(
    profile: SandboxProfile,
    gates: &[GatePolicy],
    evaluations: &[EgressEvalResult],
    dest_path: &Path,
) -> Result<CordonAuditReport, String> {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let report = CordonAuditReport {
        schema_version: "cordon.audit.v1".to_string(),
        generated_unix_secs: now,
        profile: profile.slug().to_string(),
        posture_score: compute_posture_score(gates),
        gates: gates.to_vec(),
        hardening_checks: default_hardening_checks(gates),
        egress_evaluations: evaluations.to_vec(),
    };
    let json = serde_json::to_string_pretty(&report)
        .map_err(|e| format!("failed to serialize audit report: {e}"))?;
    std::fs::write(dest_path, json)
        .map_err(|e| format!("failed to write audit report {}: {e}", dest_path.display()))?;
    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn five_gates_sum_to_100() {
        let gates = default_five_gates();
        assert_eq!(gates.len(), 5);
        assert_eq!(compute_posture_score(&gates), 100);
    }

    #[test]
    fn egress_blocks_imds_and_rfc1918_and_allows_github_in_dev() {
        let rules = SandboxProfile::Dev.default_egress_rules();
        let gh = evaluate_egress_url("https://api.github.com/repos", &rules, true);
        assert!(gh.allowed);
        let imds = evaluate_egress_url("http://169.254.169.254/latest/meta-data/", &rules, true);
        assert!(!imds.allowed);
        assert_eq!(imds.matched_rule, "deny-imds");
        let rfc1918 = evaluate_egress_url("http://10.0.0.5:6379/", &rules, true);
        assert!(!rfc1918.allowed);
        let unknown = evaluate_egress_url("https://evil.example.com/", &rules, true);
        assert!(!unknown.allowed);
        assert_eq!(unknown.matched_rule, "default-deny");
    }

    #[test]
    fn strict_profile_denies_all_egress() {
        let rules = SandboxProfile::Strict.default_egress_rules();
        let gh = evaluate_egress_url("https://api.github.com/repos", &rules, true);
        assert!(!gh.allowed);
    }

    #[test]
    fn export_audit_writes_valid_json() {
        let gates = default_five_gates();
        let rules = SandboxProfile::AiAgent.default_egress_rules();
        let evals: Vec<EgressEvalResult> = sample_egress_urls()
            .iter()
            .map(|u| evaluate_egress_url(u, &rules, true))
            .collect();
        let path = std::env::temp_dir().join("cordon-gpui-test-audit.json");
        let report = export_audit_json(SandboxProfile::AiAgent, &gates, &evals, &path);
        assert!(report.is_ok());
        let text = std::fs::read_to_string(&path).unwrap_or_default();
        assert!(text.contains("cordon.audit.v1"));
        assert!(text.contains("ai-agent"));
        let _ = std::fs::remove_file(&path);
    }
}
