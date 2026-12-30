# Cordon Quickstart (Linux)

- **Service**: PyCentric Cordon (`pycentric-cordon` v1.0.0)
- **Audience**: operators and contributors evaluating the open core (the internal audience manifest is not published)
- **Deep-dive guide**: [`docs/OPERATIONS_AND_WORKLOAD_GUIDE.md`](OPERATIONS_AND_WORKLOAD_GUIDE.md)

This guide takes you from prerequisites to your first sandboxed run and back to a clean uninstall. Every command below is verified against the shipped CLI and scripts.

---

## 1. Prerequisites

| Requirement | Minimum | Notes |
| :--- | :--- | :--- |
| Linux kernel | `>= 5.15` (`6.8+` recommended) | Ubuntu 24.04+ provides AppArmor 4.0 `abi <abi/4.0>` support |
| Bubblewrap (`bwrap`) | any | Gate 3 VFS/PID/IPC isolation engine (required) |
| `iproute2` (`ip`) | any | Gate 1 network namespace and veth management (required) |
| `iptables` | any | Gate 4 transparent TCP 80/443 REDIRECT (required) |
| AppArmor 4.0 | `abi <abi/4.0>` | Gate 2 MAC policy (`aa-status` reports host state) |
| `mitmproxy` (`mitmdump`) | any | Gate 4 L7 TLS inspection and policy enforcement |
| `tshark` | any | Gate 5 bounded PCAP ring capture |
| Rust toolchain | `1.89` (Edition 2024) | Matches `rust-version` in [`Cargo.toml`](../Cargo.toml) |

`cordon doctor` verifies all of the above in a **20-point diagnostic report**: the 7 toolchain binaries (`bwrap`, `ip`, `iptables`, `aa-status`, `mitmproxy`, `tshark`, `rustc`) plus `kernel_apparmor_lsm`, the live gate-confinement checks `apparmor_aa_exec` and `apparmor_confinement`, the Gate 1/5 readiness checks `agent_net_netns`, `l7_proxy_ready`, and `full_five_gate_ready`, `kernel_tiocsti_disabled`, and six optional MicroVM readiness probes (`kvm_device_accessible`, `tun_device_accessible`, `microvm_vmm_binaries`, `microvm_kernel_images`, `microvm_rootfs_images`, `btrfs_reflink_support`). The netns and L7 checks are non-required capability checks: when they fail, inspected and allowlist profiles fail closed to `--unshare-net` and dry-run reports the effective airgap gates instead of claiming Gate 1 or Gate 5.

When the AppArmor LSM is enabled, `apparmor_aa_exec` and `apparmor_confinement`
are required for a healthy report. The confinement check performs an offline
Bubblewrap launch: namespaces and filesystem setup run first, all capabilities
are dropped, then AppArmor is attached and verified before the probe executes.
This avoids granting `sys_admin` to the workload policy.

---

## 2. Install

```bash
# 0. First time only: fetch Rust crates so --offline builds can resolve them
task deps:fetch       # cargo fetch --locked

# 1. Build the release binary (target/release/cordon)
task build            # cargo build --release --offline

# 2. Install user-local: ~/.local/bin/cordon + starter configs + Bash/Zsh/Fish completions
task install:local

# Alternative: system-wide tarball install under /usr (matches systemd units).
# cordon goes to /usr/bin; agent-sandbox and agent-shell go to /usr/local/bin
# so the shipped AppArmor profile attaches to the expected path.
task install:system

# Alternative: system-wide via the pc CLI orchestrator
pc install            # installs to /usr/local/bin/cordon

# One-command full host provisioning (requires sudo)
# Installs system-wide, loads native and MicroVM AppArmor policies, provisions
# Gate 1 netns and Gate 5 L7, writes /run/cordon/policy.json from the installed
# opencode config, starts cordon-l7.service, then runs `cordon doctor --strict`.
task deploy:full

# Alternative: Debian/Ubuntu package
sudo dpkg -i dist/pycentric-cordon_1.0.0_amd64.deb
```

Verify the installation and your host:

```bash
cordon doctor
```

Use strict mode in CI or production preflight to require Gate 1, Gate 2, and
Gate 5 to be live-ready:

```bash
cordon doctor --strict
```

> **CachyOS / Arch dependency note:** `anyhow`, `axum`, and the other Rust
> dependencies are Cargo crates, not Arch packages. `pacman -S anyhow` will fail.
> They are pinned in `Cargo.lock` and resolved by Cargo. Run `task deps:fetch`
> once with network access before using `--offline` builds. For a fully
> disconnected host, use `cargo vendor` and transport the vendor directory.

---

## 3. First Dry-Run (no execution, no privileges)

A dry-run compiles the full 5-gate `SandboxLaunchPlan` and prints it without executing anything. Use it to inspect the Bubblewrap argv, network namespace, AppArmor policy, and L7 proxy wiring:

```bash
# Inspect the compiled plan for an air-gapped Python run
cordon run -f configs/Cordonfile.python -w "$PWD" --dry-run -- python3 -I -V

# Inspect the plan for an AI agent workload
cordon run -f configs/Cordonfile.opencode -w "$PWD" --dry-run -- opencode
```

Check the guardrails while you are here: read-write mounts of `/` or `$HOME` are rejected with `CordonError::UnsafeWorkspaceMount` (exit code `1`):

```bash
cordon run -w / --dry-run -- true    # expected: refused with CordonError::UnsafeWorkspaceMount (exit code 1)
```

---

## 4. First Run

### 4.1 One-time network provisioning (Gate 1)

```bash
# Create the agent-net namespace + veth pair (10.200.1.2/24 <-> 10.200.1.1/24),
# fail-closed iptables rules, and IPv6 bypass disable
sudo deploy/net/setup-sandbox-net.sh up
sudo deploy/net/setup-sandbox-net.sh status
```

DNS inside the sandbox is redirected to the host-local resolver at `10.200.1.1:53` (optional `dnsmasq` query logging on the host).

### 4.2 Run a workload

```bash
# Quick mode: run any command in the current project (network fallback is automatic)
cordon run opencode

# Air-gapped untrusted Python (zero network, masked $HOME, masked credential dirs)
cordon run --offline python3 -I your_script.py

# Interactive sandboxed shell and control REPL
cordon shell
cordon repl
```

### 4.3 L7 enforcement plane (Gate 4)

In production the L7 plane runs headless `cordon l7-proxy` under `systemd` as `cordon-l7.service`, loading `/run/cordon/policy.json` (root-owned `0644`) and writing `0640` JSONL audit events to `/var/log/cordon/audit.jsonl`. `ALLOW_DOMAIN` / `DENY_DOMAIN` in your `Cordonfile` are wired into this running enforcement plane. Forensic L3/L4 capture is bounded at approximately 1 GB (`tshark -b filesize:102400 -b files:10`).

The service opens its audit file after systemd creates `LogsDirectory` and waits
up to 15 seconds for its local TCP listener before reporting startup success.
If an older unit fails with `status=209/STDOUT` because the log directory is
missing, repair just this service without repeating the full installation:

```bash
task deploy:l7
```

This reinstalls the corrected unit, reloads systemd, restarts L7, and runs
`/usr/bin/cordon doctor --strict` as root. It requires the existing policy file
from `task deploy:full`; it does not replace your policy or AppArmor profiles.

For MicroVM hosts, prepare the image and snapshot roots and install a system
Firecracker binary:

```bash
task deploy:microvm
```

The sandbox supervisor cannot execute binaries from `~/.local/bin` or `/tmp`
because the workload AppArmor profile masks the home directory and denies
temporary-directory execution. Build a QEMU guest kernel from
`deploy/microvm/kernel.config` before using `qemu-microvm`. Image roots are
`0755` so the launching user can read kernels and rootfs images; snapshots stay
`0750` and private to the service account.

If the proxy cannot bind `10.200.1.1:8080` and `ip addr show veth-host` reports
no device even though `cordon-netns.service` is active, repair the provisioner:

```bash
task deploy:network
```

This stops L7, installs the corrected netns and L7 units, reprovisions the Cordon
network, and restarts L7. **Existing Cordon network sessions will be interrupted.**
The privileged provisioner must run in the host mount namespace to publish
`/run/netns/agent-net`; workload namespaces remain isolated by Bubblewrap.

---

## 5. Uninstall

```bash
# 1. User-local binary and configs
task deploy:rollback                       # removes ~/.local/bin/cordon
rm -rf ~/.config/cordon/configs
rm -f ~/.local/share/bash-completion/completions/cordon \
      ~/.local/share/zsh/site-functions/_cordon \
      ~/.zfunc/_cordon \
      ~/.config/fish/completions/cordon.fish

# 2. System-wide (if installed via dpkg)
sudo dpkg -r pycentric-cordon

# 3. Tear down the network namespace and iptables rules
sudo deploy/net/setup-sandbox-net.sh down
```

---

## 6. Where to Go Next

- [`README.md`](../README.md): profiles, `Cordonfile` engine, HTTP control plane API map (`/openapi.json`, `Idempotency-Key`), and CI gates (`>= 90%` line coverage).
- [`agents.md`](../agents.md) & [`design.md`](../design.md): architectural invariants, module size budgets (`<= 400` lines), and W3C design tokens ([`tokens/design-tokens.json`](../tokens/design-tokens.json)).
- [`tests/tea/cordon_api.tea`](../tests/tea/cordon_api.tea) & [`tests/pummel/cordon_load.yaml`](../tests/pummel/cordon_load.yaml): E2E HTTP contract and load-testing suites.
- [`docs/OPERATIONS_AND_WORKLOAD_GUIDE.md`](OPERATIONS_AND_WORKLOAD_GUIDE.md): workload recipes, packaging, shell completions, L7/DNS/audit operations.
- [`SECURITY.md`](../SECURITY.md): STRIDE threat model and responsible disclosure.
