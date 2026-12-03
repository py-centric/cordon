//! Linux Network Namespace (`ip netns`), `veth`, and `iptables` compiler for Cordon.

use crate::domain::{CordonProfile, TapSlot};
use crate::ports::NetnsCompilerPort;

/// Generates idempotent shell commands to provision the isolated network namespace,
/// `veth` interface pair, NAT redirection to `mitmproxy`, DNS DNAT, and UDP 443 QUIC rejection.
pub fn generate_network_setup_commands(profile: &CordonProfile) -> Vec<String> {
    let ns = &profile.netns_name;
    let host_ip = &profile.host_veth_ip;
    let sb_ip = &profile.sandbox_veth_ip;
    let subnet = &profile.subnet_cidr;
    let port = profile.mitm_port;

    let mut cmds = vec![
        format!("ip netns add {ns} 2>/dev/null || true"),
        "ip link add veth-host type veth peer name veth-agent 2>/dev/null || true".to_owned(),
        format!("ip link set veth-agent netns {ns} 2>/dev/null || true"),
        format!("ip addr replace {host_ip}/24 dev veth-host"),
        "ip link set veth-host up".to_owned(),
        format!("ip netns exec {ns} ip addr replace {sb_ip}/24 dev veth-agent"),
        format!("ip netns exec {ns} ip link set veth-agent up"),
        format!("ip netns exec {ns} ip link set lo up"),
        format!("ip netns exec {ns} ip route replace default via {host_ip}"),
        format!("ip netns exec {ns} sysctl -w net.ipv6.conf.all.disable_ipv6=1 >/dev/null"),
        format!("ip netns exec {ns} sysctl -w net.ipv6.conf.default.disable_ipv6=1 >/dev/null"),
        "sysctl -w net.ipv4.ip_forward=1 >/dev/null".to_owned(),
        // Host loopback must stay unreachable from the sandbox. REDIRECT/DNAT target the
        // host-local veth address, so route_localnet is not required.
        "sysctl -w net.ipv4.conf.veth-host.route_localnet=0 >/dev/null 2>&1 || true".to_owned(),
        // Transparent HTTP/HTTPS redirection to mitmproxy (FR-4.2)
        format!(
            "iptables -t nat -C PREROUTING -i veth-host -p tcp -m multiport --dports 80,443 -j REDIRECT --to-ports {port} 2>/dev/null || iptables -t nat -A PREROUTING -i veth-host -p tcp -m multiport --dports 80,443 -j REDIRECT --to-ports {port}"
        ),
        // DNS DNAT enforcement to prevent direct external UDP/TCP 53 exfiltration (FR-4.4)
        format!(
            "iptables -t nat -C PREROUTING -i veth-host -p udp --dport 53 -j DNAT --to-destination {host_ip}:53 2>/dev/null || iptables -t nat -A PREROUTING -i veth-host -p udp --dport 53 -j DNAT --to-destination {host_ip}:53"
        ),
        format!(
            "iptables -t nat -C PREROUTING -i veth-host -p tcp --dport 53 -j DNAT --to-destination {host_ip}:53 2>/dev/null || iptables -t nat -A PREROUTING -i veth-host -p tcp --dport 53 -j DNAT --to-destination {host_ip}:53"
        ),
    ];

    if profile.block_quic_udp_443 {
        // Reject UDP 443 (QUIC/HTTP3) with ICMP port unreachable for instant RFC 9114 TCP fallback
        for chain in ["INPUT", "FORWARD"] {
            cmds.push(format!(
                "iptables -C {chain} -i veth-host -p udp --dport 443 -j REJECT --reject-with icmp-port-unreachable 2>/dev/null || iptables -I {chain} 1 -i veth-host -p udp --dport 443 -j REJECT --reject-with icmp-port-unreachable"
            ));
        }
    }

    cmds.push(format!(
        "iptables -t nat -C POSTROUTING -s {subnet} ! -d {subnet} -j MASQUERADE 2>/dev/null || iptables -t nat -A POSTROUTING -s {subnet} ! -d {subnet} -j MASQUERADE"
    ));

    // FR-4.3: Fail-closed egress firewall on FORWARD chain (drop non-redirected raw ports such as TV-07 TCP 9999)
    cmds.push(format!(
        "iptables -C FORWARD -i veth-host -p udp -d {host_ip} --dport 53 -j ACCEPT 2>/dev/null || iptables -A FORWARD -i veth-host -p udp -d {host_ip} --dport 53 -j ACCEPT"
    ));
    cmds.push(format!(
        "iptables -C FORWARD -i veth-host -p tcp -d {host_ip} --dport 53 -j ACCEPT 2>/dev/null || iptables -A FORWARD -i veth-host -p tcp -d {host_ip} --dport 53 -j ACCEPT"
    ));
    cmds.push(
        "iptables -C FORWARD -o veth-host -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT 2>/dev/null || iptables -A FORWARD -o veth-host -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT"
            .to_owned(),
    );
    cmds.push(
        "iptables -C FORWARD -i veth-host -j DROP 2>/dev/null || iptables -A FORWARD -i veth-host -j DROP"
            .to_owned(),
    );
    cmds.push(
        "ip6tables -C FORWARD -i veth-host -j DROP 2>/dev/null || ip6tables -A FORWARD -i veth-host -j DROP"
            .to_owned(),
    );

    // Host INPUT boundary: the sandbox may reach only the L7 port and the host resolver.
    // Without this, host-local services remain reachable even though FORWARD is closed.
    for rule in [
        "iptables -C INPUT -i veth-host -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT 2>/dev/null || iptables -A INPUT -i veth-host -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT".to_owned(),
        format!("iptables -C INPUT -i veth-host -p tcp --dport {port} -j ACCEPT 2>/dev/null || iptables -A INPUT -i veth-host -p tcp --dport {port} -j ACCEPT"),
        "iptables -C INPUT -i veth-host -p udp --dport 53 -j ACCEPT 2>/dev/null || iptables -A INPUT -i veth-host -p udp --dport 53 -j ACCEPT".to_owned(),
        "iptables -C INPUT -i veth-host -p tcp --dport 53 -j ACCEPT 2>/dev/null || iptables -A INPUT -i veth-host -p tcp --dport 53 -j ACCEPT".to_owned(),
        "iptables -C INPUT -i veth-host -j DROP 2>/dev/null || iptables -A INPUT -i veth-host -j DROP".to_owned(),
        "ip6tables -C INPUT -i veth-host -j DROP 2>/dev/null || ip6tables -A INPUT -i veth-host -j DROP".to_owned(),
    ] {
        cmds.push(rule);
    }

    cmds
}

/// Generates idempotent commands provisioning the Gate 3.5 MicroVM tap pool inside the profile's
/// network namespace: persistent user-owned `tcvm<n>` taps (opened by the VMM without
/// `CAP_NET_ADMIN`), one `/30` per slot in `10.200.255.0/24`, MASQUERADE to the sandbox veth so the
/// host Gate 4/5 rules apply unchanged, and fail-closed FORWARD/INPUT rules (no guest-to-guest or
/// guest-to-netns traffic).
pub fn generate_microvm_tap_commands(
    profile: &CordonProfile,
    pool_size: u8,
    owner_uid: u32,
) -> Vec<String> {
    let ns = &profile.netns_name;
    let supernet = TapSlot::SUPERNET;
    let mut cmds = Vec::new();
    for index in 0..pool_size.min(TapSlot::MAX_POOL) {
        let Ok(slot) = TapSlot::new(index) else {
            continue;
        };
        let dev = slot.device();
        cmds.push(format!(
            "ip netns exec {ns} ip tuntap add dev {dev} mode tap user {owner_uid} 2>/dev/null || true"
        ));
        cmds.push(format!(
            "ip netns exec {ns} ip addr replace {}/30 dev {dev}",
            slot.gateway()
        ));
        cmds.push(format!("ip netns exec {ns} ip link set {dev} up"));
    }
    cmds.push(format!(
        "ip netns exec {ns} sysctl -w net.ipv4.ip_forward=1 >/dev/null"
    ));
    let rules = [
        format!("-t nat POSTROUTING -s {supernet} -o veth-agent -j MASQUERADE"),
        "FORWARD -i tcvm+ -o veth-agent -j ACCEPT".to_owned(),
        "FORWARD -i veth-agent -o tcvm+ -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT"
            .to_owned(),
        "FORWARD -j DROP".to_owned(),
        "INPUT -i tcvm+ -j DROP".to_owned(),
    ];
    for rule in rules {
        let (table, chain_rule) = rule
            .strip_prefix("-t nat ")
            .map_or(("", rule.as_str()), |r| ("-t nat ", r));
        cmds.push(format!(
            "ip netns exec {ns} iptables {table}-C {chain_rule} 2>/dev/null || ip netns exec {ns} iptables {table}-A {chain_rule}"
        ));
    }
    cmds.push(format!(
        "ip netns exec {ns} ip6tables -C FORWARD -j DROP 2>/dev/null || ip netns exec {ns} ip6tables -A FORWARD -j DROP"
    ));
    cmds
}

/// Builds the `mitmproxy` / `mitmweb` command line for transparent L7 TLS interception.
pub fn build_mitmproxy_command(
    profile: &CordonProfile,
    addon_script: &str,
    web_ui: bool,
) -> Vec<String> {
    let binary = if web_ui { "mitmweb" } else { "mitmdump" };
    vec![
        binary.to_owned(),
        "--mode".to_owned(),
        "transparent".to_owned(),
        "--showhost".to_owned(),
        "--listen-host".to_owned(),
        profile.host_veth_ip.clone(),
        "--listen-port".to_owned(),
        profile.mitm_port.to_string(),
        "--set".to_owned(),
        "stream_large_bodies=5m".to_owned(),
        "-s".to_owned(),
        addon_script.to_owned(),
    ]
}

/// Builds the `tshark` ring-buffer packet capture command for `veth-host`
/// (`-b filesize:102400 -b files:10`, approx. 1 GB cap per canonical constants).
pub fn build_tshark_command(_profile: &CordonProfile, pcap_dir: &str) -> Vec<String> {
    vec![
        "tshark".to_owned(),
        "-i".to_owned(),
        "veth-host".to_owned(),
        "-b".to_owned(),
        "filesize:102400".to_owned(),
        "-b".to_owned(),
        "files:10".to_owned(),
        "-w".to_owned(),
        format!("{pcap_dir}/cordon-veth-host.pcapng"),
    ]
}

/// Builds shell commands writing the effective L7 [`crate::l7_policy::PolicyConfig`] to a
/// root-owned runtime JSON file (`0644 root:root`) with single-quote shell escaping.
pub fn build_policy_file_commands(
    policy: &crate::l7_policy::PolicyConfig,
    policy_path: &str,
) -> Vec<String> {
    let payload = serde_json::to_string_pretty(&policy.clone().normalized()).unwrap_or_default();
    let escaped = payload.replace('\'', "'\\''");
    let dir = policy_path
        .rsplit_once('/')
        .map_or(
            "/run/cordon",
            |(parent, _)| {
                if parent.is_empty() { "/" } else { parent }
            },
        );
    vec![
        format!("install -d -m 0755 {dir}"),
        format!("printf '%s\\n' '{escaped}' > {policy_path}"),
        format!("chmod 0644 {policy_path}"),
        format!("chown root:root {policy_path}"),
    ]
}

/// Builds the native Rust `cordon l7-proxy` invocation command for Gate 4 (`cordon-l7.service`).
pub fn build_l7_proxy_command(profile: &CordonProfile, policy_path: &str) -> Vec<String> {
    vec![
        "/usr/bin/cordon".to_owned(),
        "l7-proxy".to_owned(),
        "--listen".to_owned(),
        format!("{}:{}", profile.host_veth_ip, profile.mitm_port),
        "--policy-file".to_owned(),
        policy_path.to_owned(),
    ]
}

/// Default stateless implementation of [`NetnsCompilerPort`].
#[derive(Debug, Default, Clone, Copy)]
pub struct NetnsTopologyCompiler;

impl NetnsCompilerPort for NetnsTopologyCompiler {
    fn generate_network_setup_commands(&self, profile: &CordonProfile) -> Vec<String> {
        generate_network_setup_commands(profile)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::profiles::get_profile;

    #[test]
    fn canonical_capture_and_mitm_constants_are_aligned() {
        let Ok(profile) = get_profile("ai-agent") else {
            panic!("ai-agent profile missing");
        };
        let tshark = build_tshark_command(&profile, "/var/log/cordon");
        assert!(tshark.contains(&"filesize:102400".to_owned()));
        assert!(tshark.contains(&"files:10".to_owned()));
        let idx = tshark
            .iter()
            .position(|a| a == "filesize:102400")
            .unwrap_or(0);
        assert_eq!(tshark.get(idx + 2).map(String::as_str), Some("files:10"));

        let mitmdump = build_mitmproxy_command(&profile, "/etc/cordon/addon.py", false);
        let set_idx = mitmdump
            .iter()
            .position(|a| a == "--set")
            .unwrap_or(usize::MAX);
        assert_eq!(
            mitmdump.get(set_idx + 1).map(String::as_str),
            Some("stream_large_bodies=5m"),
            "mitmdump must set stream_large_bodies=5m"
        );
    }

    #[test]
    fn dns_dnat_targets_host_veth_resolver() {
        let Ok(profile) = get_profile("ai-agent") else {
            panic!("ai-agent profile missing");
        };
        let joined = generate_network_setup_commands(&profile).join("\n");
        let expected = format!(
            "--dport 53 -j DNAT --to-destination {}:53",
            profile.host_veth_ip
        );
        assert!(joined.contains(&expected));
        assert!(
            joined.matches(&expected).count() >= 2,
            "udp and tcp DNS DNAT"
        );
    }

    #[test]
    fn microvm_tap_pool_is_isolated_and_masqueraded_inside_the_netns() {
        let Ok(profile) = get_profile("untrusted-code") else {
            panic!("profile missing");
        };
        let cmds = generate_microvm_tap_commands(&profile, 2, 1000);
        let joined = cmds.join("\n");
        let ns = &profile.netns_name;
        assert!(joined.contains(&format!(
            "ip netns exec {ns} ip tuntap add dev tcvm0 mode tap user 1000"
        )));
        assert!(joined.contains("ip addr replace 10.200.255.5/30 dev tcvm1"));
        assert!(!joined.contains("tcvm2"));
        assert!(
            joined.contains("-t nat -A POSTROUTING -s 10.200.255.0/24 -o veth-agent -j MASQUERADE")
        );
        assert!(joined.contains("iptables -A FORWARD -j DROP"));
        assert!(joined.contains("iptables -A INPUT -i tcvm+ -j DROP"));
        assert!(joined.contains("ip6tables -A FORWARD -j DROP"));
        assert!(
            !joined.contains(&profile.subnet_cidr),
            "tap pool must not reuse the veth subnet"
        );
        assert_eq!(
            generate_microvm_tap_commands(&profile, 200, 0)
                .iter()
                .filter(|c| c.contains("tuntap add"))
                .count(),
            16
        );
    }

    #[test]
    fn mitm_tshark_policy_and_l7_proxy_commands_are_well_formed() {
        let profile =
            crate::profiles::get_profile("ai-agent").unwrap_or_else(|e| panic!("profile: {e}"));
        let mitm_dump = build_mitmproxy_command(&profile, "/etc/cordon/addon.py", false);
        assert_eq!(mitm_dump[0], "mitmdump");
        let mitm_web = build_mitmproxy_command(&profile, "/etc/cordon/addon.py", true);
        assert_eq!(mitm_web[0], "mitmweb");

        let tshark = build_tshark_command(&profile, "/var/log/cordon");
        assert!(tshark.contains(&"/var/log/cordon/cordon-veth-host.pcapng".to_owned()));

        let policy = crate::l7_policy::PolicyConfig::default();
        let policy_cmds = build_policy_file_commands(&policy, "/run/cordon/policy.json");
        assert_eq!(policy_cmds.len(), 4);
        assert!(policy_cmds[0].contains("install -d -m 0755 /run/cordon"));

        let l7_cmd = build_l7_proxy_command(&profile, "/run/cordon/policy.json");
        assert_eq!(l7_cmd[1], "l7-proxy");
    }
}
