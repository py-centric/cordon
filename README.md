# Cordon (`pycentric-cordon`) - Type-Safe Rust & Dual-Stack Edition

[![License: AGPL-3.0-only](https://img.shields.io/badge/License-AGPL--3.0--only-blue.svg)](LICENSE)

> [!NOTE]
> **Open core model in one line:** the engine is AGPL-3.0-only; supported enterprise packages and internal governance docs are proprietary.
> **Open core licensing.** The Cordon engine is free and open source software under the **GNU Affero General Public License v3 only** (`AGPL-3.0-only`, see [`LICENSE`](LICENSE)). Internal governance/commercial/legal documents, the PyCentric `pc` orchestrator integration, and PyCentric-branded distribution packages (`pycentric-cordon` `.deb`/`.rpm`/tarball/wheel/Flatpak builds) remain proprietary to PyCentric (Pty) Ltd and are **not** covered by the AGPL grant. See [`NOTICE.md`](NOTICE.md) for the full scope map and [`LICENSE-PYCENTRIC.md`](LICENSE-PYCENTRIC.md) for the proprietary terms. "PyCentric", "Cordon", and `pycentric-cordon` are trade marks of PyCentric (Pty) Ltd; no trade mark rights are granted.

> [!IMPORTANT]
> **Host validation status: CachyOS only.** The full host deployment path (system-wide install, AppArmor policy loading, `agent-net` provisioning, and `cordon-l7.service`) has only been tested on **CachyOS**. Other Linux distributions are unverified and should be treated as experimental until they pass `cordon doctor --strict` and an end-to-end allowed/blocked L7 request test.

**Security-tool evaluators:** Cordon blocks pre-sandbox interpreter hijacking, unsafe root/`$HOME` read-write mounts, in-workspace `.git` hook tampering, and secret or mutating-verb egress to package registries (details in Key Security Invariants below). Run `cordon doctor` (20-point host attestation report; machine-readable via `cordon --json doctor` or `GET /api/v1/doctor`) and read the [Security Threat Model & Disclosure Policy (`SECURITY.md`)](SECURITY.md).

**Cordon: zero-unsafe Rust Linux execution sandbox with a reproducible Cordonfile engine and L3-L7 network inspection (netns, AppArmor, bubblewrap, L7 egress policy, PCAP). AGPL-3.0-only.**  
*Engineered and Governed by PyCentric (`ADR-L0-SEC-02` | [Operations & Workload Guide](docs/OPERATIONS_AND_WORKLOAD_GUIDE.md))*

---

## 1. Overview

See [docs/architecture.md](docs/architecture.md) for the verified Mermaid system overview, 5-gate confinement runtime flow, port map (`:8080`, `:8081`, `:8095`, `:8787`), directory structure, and crate/client dependencies.

**Cordon** is a lightweight, zero-unsafe (`#![forbid(unsafe_code)]`), type-safe Rust security perimeter and network telemetry control plane for Linux (`>= 5.15` / `6.8+`). Originally designed to contain semi-trusted local AI CLI coding agents (`opencode`, `antigravity`, `claude`, `aider`), Cordon generalizes the **5-gate kernel isolation pipeline** to run **any software or code** directly against host workspaces without Docker container bloat or UID/GID remapping friction:

$$\text{Host Shell / Cordonfile} \rightarrow \text{Gate 1: ip netns} \rightarrow \text{Gate 2: AppArmor 4.0 MAC} \rightarrow \text{Gate 3: Bubblewrap VFS} \rightarrow \text{Gate 4: L7 mitmproxy} \rightarrow \text{Gate 5: tshark PCAP}$$

```mermaid
flowchart LR
    subgraph Orchestration["PyCentric pc CLI & Configs"]
        PC["pc CLI (pc.toml)"]
        CF["Cordonfile / Cordonfile.toml"]
    end

    subgraph FiveGates["Cordon 5-Gate Kernel & Network Sandbox"]
        G1["Gate 1: ip netns + veth\n(cordon-agent-ns 10.200.1.0/24)"]
        G2["Gate 2: AppArmor 4.0 MAC\n(abi <abi/4.0>, userns)"]
        G3["Gate 3: Bubblewrap VFS\n(--ro-bind / --bind / --tmpfs)"]
        G4["Gate 4: iptables REDIRECT to L7 mitmproxy\n(TCP 80/443 -> :8080, secret scan, POST verb guard)"]
        G5["Gate 5: tshark PCAP ring\n(-b filesize:102400 -b files:10, ~1 GB)"]
    end

    subgraph Workloads["Sandboxed Workloads"]
        W1["opencode CLI"]
        W2["antigravity Agent"]
        W3["python3 -I / uv"]
        W4["cargo / pip / npm"]
    end

    PC --> G1
    CF --> G1
    G1 --> G2 --> G3 --> G4 --> G5
    G5 --> W1 & W2 & W3 & W4
```

### Key Security Invariants (`ADR-L0-SEC-02`)
- **Zero Pre-Sandbox Interpreter Hijacking**: Compiled to a standalone native ELF binary (startup latency is canonical metric `M1`; the `M1`-`M4` metric definitions are defined in internal governance (not published)), eliminating `PYTHONPATH` or `.pth` injection vectors before namespace entry.
- **Reproducible `Cordonfile` & `Cordonfile.toml` Environments**: Define shareable, version-controlled sandbox environments (`FROM`, `WORKDIR`, `MOUNT`, `MASK`, `MASK_DIR`, `ALLOW_DOMAIN`, `DENY_DOMAIN`, `ENV`, `CMD`) just like a `Dockerfile` or `Containerfile`, without container image bloat.
- **Compile-Time Typestate Invariants**: `CanonicalPath` guarantees physical `realpath` resolution before a `SandboxLaunchPlan` can be constructed (`FR-1.2`), and refuses to mount `/` or `$HOME` read-write on both `--workspace` and `-v <path>:rw` / `--bind-rw` mounts (`CordonError::UnsafeWorkspaceMount`, HTTP `422`).
- **Repository `.git` Tamper Protection (`EC-01`)**: Automatically overlays `--ro-bind-try <workspace>/.git <workspace>/.git` inside read-write workspaces so confined agents cannot poison `.git/hooks`.
- **Mutating HTTP Method & Secret Egress Guard (`FR-5.4` & `UC-02`)**: Permits `POST` to approved LLM inference APIs while blocking `POST`/`PUT`/`PATCH`/`DELETE` exfiltration to read-only package registries (`pypi.org`, `crates.io`, `registry.npmjs.org`) and scanning payloads against 6 high-precision secret signature families (`SECRET_GITHUB_PAT`, `SECRET_OPENAI_KEY`, `SECRET_AWS_ACCESS_KEY`, `SECRET_PRIVATE_KEY_PEM`, `SECRET_JWT_BEARER`, `SECRET_ENV_ASSIGNMENT`), with fine-grained `github_pat_...` and AWS `ASIA...` temporary key formats.
- **Strict Memory & Panic Safety**: Enforces `#![forbid(unsafe_code)]` and `#![deny(clippy::unwrap_used, clippy::expect_used)]` across all Rust library and binary targets (`>= 90%` LLVM line coverage target; CI enforces the measured baseline floor).

---

## 2. Six Universal Workload Profiles

| Profile | Workload Kind | Filesystem Mode | Network Mode | `.git` RO Guard | Target Use Case |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **`ai-agent`** | `AiAgent` | `WorkspaceRw` | `Inspected` | `true` | Local AI CLI coding agents (`opencode`, `antigravity`, `claude`, `aider`) |
| **`untrusted-code`** | `UntrustedCode` | `WorkspaceRo` | `None` | `true` | Arbitrary untrusted scripts (`python3 -I`, `uv`), CTF binaries, and downloaded tools |
| **`package-build`** | `PackageBuild` | `WorkspaceRw` | `AllowlistOnly` | `true` | Supply-chain builds (`npm install`, `pip install`, `cargo build`) |
| **`network-audit`** | `NetworkAudit` | `WorkspaceRo` | `Inspected` | `true` | Closed-source binary telemetry auditing (`tshark` PCAP + `mitmproxy`) |
| **`gui-desktop`** | `GuiDesktop` | `WorkspaceRo` | `Inspected` | `true` | Sandboxed Wayland GUI apps with GPU `/dev/dri` and X11 keylogger block |
| **`airgapped`** | `Airgapped` | `StrictRo` | `None` | `true` | Offline cryptographic key ceremonies and deterministic batch jobs |

---

## 3. PyCentric `pc` CLI Orchestrator (`pc.toml`)

Cordon adopts the **PyCentric `pc` CLI** (installed on `PATH`) via [`pc.toml`](pc.toml) and [`Taskfile.yml`](Taskfile.yml):

```bash
# Verify developer workstation & polyglot toolchains (Rust, Flutter, go-task)
pc doctor

# Build optimized release artifacts
pc build --release

# Run static analysis (cargo clippy -D warnings, flutter analyze) and format checks
pc lint
pc fmt --check

# Run tiered test suites (fast | integration | contract | stress | all)
pc test --mode fast
pc test --mode integration
pc test --mode contract
pc test --coverage

# Package redistributable bundles (.deb, .rpm, AppImage, Flatpak) or install system-wide
pc package deb
pc install
```

---

## 4. Reproducible Configs (`Cordonfile`) & Workload Recipes

See the complete **[Operations, Workload Execution & Packaging Guide (`docs/OPERATIONS_AND_WORKLOAD_GUIDE.md`)](docs/OPERATIONS_AND_WORKLOAD_GUIDE.md)** for architectural diagrams and deep-dive recipes.

### 4.1 Managing Reproducible Environment Templates
```bash
# List built-in starter templates (opencode, antigravity, python-sandbox, package-build)
cordon config list-templates

# Initialize a Cordonfile or Cordonfile.toml in your project
cordon config init --template opencode --format cordonfile --output ./Cordonfile
cordon config init --template antigravity --format toml --output ./Cordonfile.toml

# Validate a config file and inspect the resolved 5-gate profile
cordon config validate --file configs/Cordonfile.opencode
```

### 4.2 Running `opencode`, `antigravity`, and Python Code + Mounting Host Folders
```bash
# 1. Run OpenCode CLI with a read-only reference repo mount and writable workspace
cordon run -f configs/Cordonfile.opencode \
  -w ~/projects/cordon \
  -v ~/projects/shared-docs:ro \
  -e ANTHROPIC_API_KEY="${ANTHROPIC_API_KEY:-}" \
  --dry-run -- opencode

# 2. Run Antigravity coding assistant with brain artifact directory mounted read-write
cordon run -f configs/Cordonfile.antigravity \
  -w ~/projects/cordon \
  -v ~/.gemini/antigravity/brain:rw \
  -v ~/.gemini/config:ro \
  --dry-run -- bash --norc

# 3. Run untrusted Python / uv code in a zero-network air-gapped sandbox with a dataset mounted read-only
cordon run -f configs/Cordonfile.python \
  -w ~/projects/cordon \
  -v /tmp/datasets:ro \
  -v /tmp/output:rw \
  --dry-run -- python3 -I script.py

# 4. Run isolated package builds (cargo / pip / npm) with registry-only L7 egress
cordon run -f configs/package-build.cordon.toml \
  -w ~/projects/cordon \
  --dry-run -- cargo build --release

# 5. Execute a Cordonfile directly like a shell script (via #!/usr/bin/env -S cordon run -f)
./configs/Cordonfile.antigravity
./configs/Cordonfile.opencode
```

### 4.3 Exposing Specific Host Programs (`bat`, `ripgrep`) & Pre-Populated Command/Directory Groups
When running `antigravity`, `opencode`, or an interactive shell, you can expose specific host tools (even if installed in `~/.cargo/bin` or `~/.local/bin` or masked by a strict profile) individually or via pre-populated groups:

```bash
# Inspect all 8 pre-populated command groups and 6 filesystem directory groups
cordon groups

# Expose bat and ripgrep (rg) + mount XDG tool configs from the CLI
cordon run --allow-bin bat --allow-bin rg --allow-group search-tools --mount-group xdg-config \
  -f configs/Cordonfile.antigravity

# Or inside the interactive Cordon REPL (cordon repl):
#   cordon[ai-agent]> allow-bin bat rg fd jq
#   cordon[ai-agent]> allow-group coreutils shell-builtins search-tools vcs-git
#   cordon[ai-agent]> mount-group xdg-config agent-state
#   cordon[ai-agent]> ./configs/Cordonfile.antigravity
```

- **8 Pre-Populated Command Groups (`allow-group` / `--allow-group` / `ALLOW_GROUP`)**:
  `coreutils`, `shell-builtins`, `search-tools` (`rg`, `ripgrep`, `bat`, `fd`, `fzf`, `jq`, `yq`, `grep`, `find`, `sed`, `awk`, `tree`), `vcs-git`, `rust-toolchain`, `python-uv`, `node-web`, `net-diag`.
- **6 Pre-Populated Filesystem Directory Groups (`mount-group` / `--mount-group` / `MOUNT_GROUP`)**:
  `system-libs` (`:ro`), `ssl-certs` (`:ro`), `xdg-config` (`:ro`), `agent-state` (`:rw`), `toolchain-caches` (`:ro`), `temp-scratch` (`:rw`).

### 4.4 Interactive Sandbox REPL (`cordon repl`), Keyboard Shortcuts & Tmux-Style Plugin Ecosystem
`cordon repl` features a raw-mode `crossterm` line editor ([`src/repl_editor.rs`](src/repl_editor.rs)) with live ANSI syntax highlighting, persistent history (`~/.local/share/cordon/repl_history` or `$CORDON_HISTFILE`), and a tmux-inspired plugin ecosystem ([`src/plugins.rs`](src/plugins.rs), [`plugins/`](plugins)):

| Shortcut / Command | Action |
| :--- | :--- |
| `Up` / `Down` (`Ctrl-P` / `Ctrl-N`) | Navigate persistent command history |
| `Ctrl-R` | Incremental reverse-i-search through command history |
| `Right` / `Ctrl-F` / `End` | Accept Fish-style inline ghost autosuggestion |
| `Tab` | Contextual completion for commands, `./configs/*`, groups, and plugins |
| `Ctrl-U` / `Ctrl-K` / `Ctrl-W` | Kill line before cursor / kill to end of line / delete previous word |
| `Ctrl-A` / `Ctrl-E` / `Ctrl-L` | Move to start of line / end of line / clear terminal screen |
| `ls [configs\|mounts\|bins\|groups\|plugins]` | Shorthand to list executable `Cordonfile`s, mounts, binaries, groups, or plugins |
| `./<Cordonfile\|script>` | Load and execute a `Cordonfile` or workspace script directly |
| `set -g @plugin 'cordon-plugins/<name>'` | Tmux-style directive to load `cordon-fish` or `cordon-hud` |
| `t` | Cycle semantic colour themes inside the TUI |

#### TUI colour profiles

```bash
# Select a built-in theme, or use CORDON_THEME / ~/.config/cordon/theme.toml.
cordon tui --theme high-contrast

# Custom semantic palette (TOML): foreground, muted, border, focus, selection,
# allow, block, warning, direct_risk. Colours accept #RRGGBB, ANSI names,
# ansi:<index>, and default.
```

Built-ins: `dark`, `light`, `warm-paper`, `high-contrast`, `monochrome`, `terminal`, `nord`, `solarized-dark`, `solarized-light`, `dracula`, `gruvbox-dark`, and `gruvbox-light`. `NO_COLOR` and `TERM=dumb` force monochrome output. Colour is never the only status signal: verdicts, focus markers and selection pointers remain textual.

- **Built-in First-Party Plugins (`cordon plugin list` / `cordon plugin info <name>`)**:
  - [`plugins/cordon-fish/plugin.toml`](plugins/cordon-fish/plugin.toml): Fish-shell inline ghost autosuggestions, live token syntax coloring (valid commands in bold green, unknown in bold red, flags in cyan, strings in yellow, groups in bold magenta, existing paths underlined in blue), and abbreviated `prompt_pwd` (`~/P/cordon`).
  - [`plugins/cordon-hud/plugin.toml`](plugins/cordon-hud/plugin.toml): Tactical Heads-Up Display (HUD) multi-segment telemetry prompt (`cordon[profile|git:branch|net:mode|~/P/cordon]> `), preloaded `search-tools` + `xdg-config` groups, and curated aliases (`ag`, `oc`, `py`, `bat-rg`, `ll`, `lm`, `lb`, `lg`, `lp`, `airgap`, `hostnet`).

---

### 4.4.1 Enforced cgroup v2 Resource Quotas

Live launches apply memory, CPU and PID limits through `systemd-run --scope`:
`MemoryMax` (plus `MemorySwapMax=0`), `CPUQuota`, and `TasksMax`. `/tmp`, `/var/tmp` and `/dev/shm` are sized with Bubblewrap `--size`. Profiles define defaults, and Cordonfiles/TOML may override `memory_limit_mb`, `cpu_quota_percent`, and `pids_max`.

Quotas fail closed when `systemd-run` is unavailable. Set `CORDON_ALLOW_UNENFORCED_QUOTAS=1` only on a deliberately degraded host. AppArmor-enabled hosts refuse launches without a verified enforce-mode profile. `CORDON_REQUIRE_APPARMOR=1` also requires AppArmor on hosts where the LSM is disabled or absent.

AppArmor discovery preserves kernel profile-list errors instead of treating them as
an empty list. If securityfs denies access, Cordon probes the rendered policy and
then `agent_shell` using a harmless `aa-exec` transition, accepting only the exact
`<profile> (enforce)` process label. Unverifiable transitions fail closed with an
explicit diagnostic (HTTP 503 for API callers). Bubblewrap creates the namespaces,
applies filesystem isolation, and drops all capabilities before running `aa-exec`
inside the sandbox. The workload policy retains its `sys_admin` denial rather than
granting bootstrap privileges to the workload. A launcher guard checks enforce mode
immediately before workload execution; runtime adaptation preserves that guard.
MicroVMs require their dedicated `cordon_<slug>_microvm` policy;
they never fall back to `agent_shell`. `cordon --json doctor` reports the profile
list permission error separately from a real offline Bubblewrap confinement probe.
On AppArmor-enabled hosts, failed utility or confinement checks make doctor unhealthy.

Install the per-profile policies so Cordon uses `cordon_<slug>` instead of the
generic `agent_shell` fallback. The installer renders, syntax-checks, and loads
all six native policies, with optional MicroVM variants:

```bash
# Preview without root
deploy/apparmor/install-cordon-policies.sh --dry-run

# Load the six native policies
sudo deploy/apparmor/install-cordon-policies.sh

# Also load cordon_<slug>_microvm variants
sudo deploy/apparmor/install-cordon-policies.sh --microvm

# Verify every selected policy is loaded in enforce mode
deploy/apparmor/install-cordon-policies.sh --check
```

`cordon doctor` now reports `agent_net_netns`, `l7_proxy_ready`, and
`full_five_gate_ready`. The first two are non-required capability checks: when
they fail, inspected and allowlist profiles fail closed to `--unshare-net`
instead of claiming Gate 1 or Gate 5. Dry-run attestation uses the effective
gates, not the requested gates. `cordon doctor --strict` exits non-zero unless
`full_five_gate_ready` passes, which is the correct gate for CI and production
preflight checks.

### 4.5 Optional Gate 3.5: KVM MicroVM Isolation

For workloads where a host-kernel exploit is in scope (binary detonation, fuzzing, untrusted root), Cordon can run the workload under a dedicated guest kernel. The VMM itself runs **inside** Gates 1-3, so guest traffic still passes through the L7 policy and PCAP gates, and live-workspace guests inherit the read-only `.git` protection. Two engines are planned: QEMU `-M microvm` (live workspace over virtio-fs) and Firecracker (sealed block images, snapshot restore).

Cordon now ships the live Gate 3.5 supervisor and `cordon-guest-init` guest PID 1. QEMU `-M microvm` uses virtio-fs for live workspaces; Firecracker uses sealed ext4 images. The supervisor starts virtiofsd and the VMM inside Gates 1-3, applies the Firecracker API sequence, sends the versioned command envelope over virtio-serial or vsock, waits for the guest exit event, and cleans up run-scoped images and sockets. Prerequisites are `/dev/kvm`, the selected VMM, `virtiofsd` for QEMU, a kernel/rootfs image, and `mke2fs` for sealed workspaces. Install creates `/var/lib/cordon/kernels`, `/var/lib/cordon/images`, and `/var/lib/cordon/snapshots`; build a QEMU-qualified kernel from [`deploy/microvm/kernel.config`](deploy/microvm/kernel.config) using [`deploy/microvm/README.md`](deploy/microvm/README.md). Review plans with `--dry-run` or `inspect-cmd`.

```bash
# Review the plan first
cordon run --dry-run -p untrusted-code -w /tmp/sample \
  --vm-backend firecracker \
  --vm-kernel /var/lib/cordon/kernels/vmlinux-microvm \
  --vm-rootfs /var/lib/cordon/images/alpine-audit.erofs -- ./sample

# Live launch (requires /dev/kvm, Firecracker, a MicroVM kernel and rootfs)
cordon run -p untrusted-code -w /tmp/sample \
  --vm-backend firecracker \
  --vm-kernel /var/lib/cordon/kernels/vmlinux-microvm \
  --vm-rootfs /var/lib/cordon/images/alpine-audit.erofs -- ./sample
```

The packaged `.deb` and tarball install `cordon-guest-init` at `/usr/lib/cordon/cordon-guest-init`. Development builds resolve the sibling `cordon-guest-init` binary automatically. Sealed block guests run it from the rootfs image; live virtio-fs guests receive a read-only bind at `/tmp/cordon-vm/cordon-guest-init` inside the sandbox. Sealed block guests require `mke2fs`; QEMU live-workspace guests require `qemu-system-x86_64` and `virtiofsd`.

Design, threat model, and roadmap: [`docs/design/microvm-isolation.md`](docs/design/microvm-isolation.md).

GPUI desktop qualification matrix and remaining blockers: [`docs/design/gpui-release-qualification.md`](docs/design/gpui-release-qualification.md).

## 5. Packaging, Distribution & Shell Completions (`dist/` & `packaging/`)

Cordon ships with a reproducible packaging pipeline ([`scripts/package-dist.sh`](scripts/package-dist.sh) and [`packaging/`](packaging)) supporting validated standalone Linux tarballs, Debian/Ubuntu `.deb`, `systemd` service units, and native **Bash**, **Zsh**, and **Fish** shell completions. RPM, AppImage, and Flatpak definitions are experimental and are not produced by the current release pipeline ([`packaging/completions/`](packaging/completions)):

```bash
# Build dist/pycentric-cordon-1.0.0-linux-x86_64.tar.gz, dist/pycentric-cordon_1.0.0_amd64.deb, and dist/SHA256SUMS
go-task package:all

# Install Cordon binary, starter configs, and Bash/Zsh/Fish completions for current user
go-task install:local

# Or generate/source completions directly for Fish, Zsh, or Bash:
cordon completions fish --output ~/.config/fish/completions/cordon.fish
cordon completions zsh  --output ~/.zfunc/_cordon
cordon completions bash --output ~/.local/share/bash-completion/completions/cordon
```

---

## 6. Repository Architecture & Documentation Map

### 6.1 Core Rust Engine (`src/`)
- [`src/domain.rs`](src/domain.rs): Validated newtypes (`CanonicalPath`, `ZarCents`), exhaustive enums (`WorkloadKind`, `NetworkMode`, `FilesystemMode`, `Verdict`, `Severity`, `EnforcementPlane`), and serializable DTOs.
- [`src/config.rs`](src/config.rs): Reproducible environment parser (`CordonEnvironmentConfig`) supporting executable `Cordonfile`, `Cordonfile.toml`, `cordon.json`, `ALLOW_BIN`, `ALLOW_GROUP`, `MOUNT_GROUP`, `PLUGIN`, and `-v /path[:ro|:rw]` volume parsing.
- [`src/groups.rs`](src/groups.rs): Pre-populated command groups (`coreutils`, `shell-builtins`, `search-tools`, `vcs-git`, `rust-toolchain`, `python-uv`, `node-web`, `net-diag`), directory groups (`system-libs`, `ssl-certs`, `xdg-config`, `agent-state`, `toolchain-caches`, `temp-scratch`), and host `$PATH` binary resolver (`resolve_host_binary`).
- [`src/plugins.rs`](src/plugins.rs): Tmux-style plugin engine (`CordonPlugin`, `set -g @plugin`, `abbreviate_fish_path`, `detect_git_branch`) and manifests for `cordon-fish` and `cordon-hud`.
- [`src/repl.rs`](src/repl.rs) & [`src/repl_editor.rs`](src/repl_editor.rs): Interactive sandbox control REPL, `crossterm` raw-mode line editor (`Up`/`Down`, `Ctrl-R`, `Ctrl-U`, `Ctrl-W`, `Tab`), Fish ghost autosuggestions, live ANSI syntax highlighting, persistent `HistoryStore`, `./` executable config runner, and `ls` shorthand.
- [`src/error.rs`](src/error.rs): `thiserror` domain error hierarchy (`CordonError`) and RFC 7807 `Rfc7807ProblemDetails` (`application/problem+json`).
- [`src/ports.rs`](src/ports.rs): Hexagonal Driver and Driven traits (`ProfileCatalogPort`, `SandboxCompilerPort`, `AppArmorCompilerPort`, `NetnsCompilerPort`, `L7PolicyEvaluatorPort`, `AuditSinkPort`).
- [`src/profiles.rs`](src/profiles.rs): Built-in catalog of the 6 universal workload profiles and `DEFAULT_POST_ALLOWED_LLM_HOSTS`.
- [`src/sandbox.rs`](src/sandbox.rs): 5-gate Bubblewrap (`bwrap`) + `ip netns` launch plan compiler, `.git` read-only overlay, `TMPDIR` build scratch, and `cordon doctor` verifier.
- [`src/apparmor.rs`](src/apparmor.rs): AppArmor 4.0 Mandatory Access Control generator (`abi <abi/4.0>`, `userns,`, `mount,`, capability/ptrace denials, BYOB `/tmp` noexec, credential & self-tampering blocks).
- [`src/network.rs`](src/network.rs): `ip netns`, `veth`, `route_localnet=0`, TCP 80/443 `REDIRECT`, DNS DNAT to the host-local resolver `10.200.1.1:53` (optional `dnsmasq` query logging), UDP 443 QUIC `icmp-port-unreachable` fallback (RFC 9114), IPv6 bypass disable (`net.ipv6` disable + `ip6tables FORWARD -j DROP`), and fail-closed `FORWARD -j DROP`.
- [`src/l7_policy.rs`](src/l7_policy.rs) & [`src/l7_proxy.rs`](src/l7_proxy.rs): Regex secret-egress scanner with SHA-256 secret fingerprinting (`secret_fingerprint`), DoH resolver blocker, mutating HTTP verb guard (`UNAUTHORIZED_MUTATING_METHOD`), domain allowlist evaluator, runtime policy file loader (`/run/cordon/policy.json`), and headless Gate 4 proxy (`cordon l7-proxy`). The native proxy forwards plain HTTP and enforces domain policy on CONNECT tunnels; transparent HTTPS payload inspection requires the mitmproxy TLS plane, and the proxy fails closed rather than claiming inspection when TLS is not terminated.
- [`src/api.rs`](src/api.rs) & [`src/dashboard.rs`](src/dashboard.rs): Async `axum` + `tokio` HTTP Control Plane and WCAG 2.1 AA four-theme console (`Light` / `Dark` / `Warm paper` / `High contrast`) with multi-locale i18n (`en`, `af`, `zu`), 5-gate tablist rail, and 1-click Fogg ($B=MAP$) attack presets.
- [`src/tui.rs`](src/tui.rs): `ratatui` + `crossterm` terminal telemetry dashboard.
- [`src/cli.rs`](src/cli.rs) & [`src/main.rs`](src/main.rs): `clap` (`derive`) + `clap_complete` CLI with `-f`/`--config`, `-v`/`--volume`, `--allow-bin`, `--allow-group`, `--mount-group`, `cordon groups`, `cordon plugin`, `cordon config`, `cordon l7-proxy`, rich `bash`/`zsh`/`fish` completions (`render_shell_completions`), and strict `stdout` JSON / `stderr` diagnostic stream separation.

### 6.2 Configs, Plugins, Packaging, Production Scripts & Multi-Platform Clients
- [`configs/`](configs): Executable reproducible configs (`Cordonfile.opencode`, `opencode.cordon.toml`, `Cordonfile.antigravity`, `antigravity.cordon.toml`, `Cordonfile.python`, `python-sandbox.cordon.toml`, `package-build.cordon.toml`).
- [`plugins/`](plugins): Tmux-style Cordon plugin manifests ([`plugins/cordon-fish/plugin.toml`](plugins/cordon-fish/plugin.toml), [`plugins/cordon-hud/plugin.toml`](plugins/cordon-hud/plugin.toml)).
- [`packaging/`](packaging) & [`scripts/package-dist.sh`](scripts/package-dist.sh): Validated `.deb`, tarball, `systemd`, `completions/` (`cordon.bash`, `_cordon`, `cordon.fish`), man page, tldr pages, and host lifecycle pipeline. RPM, AppImage, and Flatpak definitions remain experimental.
- [`deploy/`](deploy): Production host deployment scripts (`deploy/bin/agent-sandbox`, `deploy/bin/agent-shell`, `deploy/net/setup-sandbox-net.sh`, `deploy/apparmor/usr.local.bin.agent-shell`, `deploy/tests/verify_sandbox_tv.sh`). The L7 enforcement plane runs `cordon l7-proxy` headless under `systemd` (`cordon-l7.service`) writing `0640` JSONL audit events to `/var/log/cordon/audit.jsonl`.
- [`gpui_client/`](gpui_client): Native GPUI desktop operations console with sandbox CRUD, MicroVM lifecycle, jobs and logs, snapshots, images, profiles, five-gate explainer, L7 simulator, config preview, themes, localization, Doctor, metrics, and audit monitoring.
- [`flutter_client/`](flutter_client): Multi-platform Flutter companion UI (`Mobile < 600px`, `Tablet 600-840px`, `Desktop > 840px`) with Material 3 Tri-Theme and ARB localization.
- `docs/newsletter/post-your-ai-agent-runs-as-you.php` (internal (not published) staging artifact for the PyCentric web site): Public-safe web newsletter (problem framing, protection outcomes, exposure self-check). Contains no implementation details; keep it that way.

### 6.3 Governance & Architecture Documentation
- [Operations, Workload Execution & Packaging Guide (`docs/OPERATIONS_AND_WORKLOAD_GUIDE.md`)](docs/OPERATIONS_AND_WORKLOAD_GUIDE.md)
- [CLI man page (`docs/man/cordon.1`)](docs/man/cordon.1) and [tldr pages (`docs/tldr/`)](docs/tldr): command reference, examples, exit status, environment, and common workflows.
- [Security Threat Model & Disclosure Policy (`SECURITY.md`)](SECURITY.md)
- [GNU AGPL v3 only (`LICENSE`)](LICENSE): the Cordon open core is free and open source software under `AGPL-3.0-only`.
- [`NOTICE.md`](NOTICE.md): licensing scope map (open core vs excluded works) and trade mark notice.
- [`LICENSE-PYCENTRIC.md`](LICENSE-PYCENTRIC.md): proprietary terms for the excluded works (internal governance, commercial, and legal documents, `pc.toml`) and for PyCentric-branded distribution packages.
- [Open Core FAQ (`docs/OPEN_CORE_FAQ.md`)](docs/OPEN_CORE_FAQ.md): plain-language answers on the licensing model, free vs paid, and commercial procurement.
- Internal governance documentation (internal (not published), not part of this repository mirror): ADR-L0-SEC-02 (5-Gate Kernel Sandbox & L3-L7 Network Architecture), the Product Requirements Document, the Executive Feasibility Study & ZAR Unit Economics, and the Flutter UI/UX Constitutional Sign-Off.

---

## 7. Open Core, Licensing & Procurement

Cordon is open core: the engine is `AGPL-3.0-only`; supported enterprise packages and internal governance/commercial/legal documents are proprietary (see [`NOTICE.md`](NOTICE.md) for the scope map and [`LICENSE-PYCENTRIC.md`](LICENSE-PYCENTRIC.md) for the proprietary terms).

### What `AGPL-3.0-only` requires
- **Network use (AGPL section 13)**: if you make Cordon available to users over a network (for example, wrapping it in a hosted service or SaaS), you must offer those users the Corresponding Source of your deployment.
- **Unmodified internal self-hosting**: running Cordon internally, unmodified, creates no obligations beyond the licence you already have.
- **Modifications**: if you modify the engine and distribute the modified version, or make it available to users over a network, source disclosure obligations attach to your modified version.
- **Corresponding Source**: Corresponding Source for a running instance is available at https://github.com/pycentric/cordon/tree/v<version> (the tag matching the running version). This matches the `GET /api/v1/meta` response (`licence`, `corresponding_source`) and the dashboard, TUI, and Flutter footers.

### Commercial alternative for AGPL-blocked procurement
If `AGPL-3.0-only` is blocked by your procurement or distribution policy (for example, embedding Cordon in a proprietary product, appliance, or closed hosted service), PyCentric offers commercial terms for the branded `pycentric-cordon` distribution: contact [legal@pycentric.co.za](mailto:legal@pycentric.co.za). The supported enterprise distribution ships under commercial terms ([`LICENSE-PYCENTRIC.md`](LICENSE-PYCENTRIC.md) Part B) under separately executed commercial terms; support/SLA entitlements apply only when expressly contracted.

### Trade marks
"PyCentric", "PyCentric Cordon", "Cordon", `pycentric-cordon`, and `org.pycentric` are trade marks of PyCentric (Pty) Ltd. The AGPL grant conveys no trade mark rights (AGPL section 7(e)). Forks and modified builds must not use PyCentric marks in a way that implies endorsement or origin by PyCentric.

---

## 7.1 Native GPUI Sandbox Workbench (`gpui_client/`)

The GPUI desktop client is the primary desktop operations console. It provides full sandbox CRUD, resource quota editing, MicroVM lifecycle and snapshots, launch-plan inspection, host Doctor reports, audit monitoring, the five-gate explainer, an L7 policy simulator, arbitrary Cordonfile preview, a structured Cordonfile builder with server-side validation and real template content, rendered AppArmor/network policy, global job inventory with per-job logs, filtered audit and log views, responsive resizable panes, persisted workbench customization, session-only connection reconfiguration, a shaped editor with IME, mouse selection, find/replace and syntax highlighting, light, dark, warm paper and high-contrast themes, and `en`/`af`/`zu` localization. Flutter remains the mobile, tablet, and web companion. Linux x86_64 on X11 and Wayland is the qualified desktop target for this release.

```bash
# Terminal 1
cordon serve --host 127.0.0.1 --port 8095

# Terminal 2
CORDON_API_URL=http://127.0.0.1:8095 task gui:run

# Build and install the desktop binary, launcher, and icon
task gui:build
bash scripts/package-dist.sh gui

# Verify the package and run the opt-in desktop soak
task gui:package
task gui:soak

# GPUI actions, state, API, form, editor, and theme coverage gate
task gui:coverage
```

The workbench is a separate crate (`gpui_client/`) so the headless engine and TUI remain independent. It stores nothing locally; all CRUD state lives in the control plane's `sandboxes.json` (`$CORDON_STATE_DIR`, `$XDG_DATA_HOME/cordon`, or `~/.local/share/cordon`). It can create, configure, compile, run, stop, and inspect sandboxes and MicroVM definitions, including kernel/rootfs images, snapshots, and rate limits. Live launch requires the host KVM, VMM and image prerequisites described in section 4.5; snapshot creation additionally requires write access to `/var/lib/cordon/snapshots` and pauses the Firecracker guest before writing the snapshot.

The client keeps one refresh in flight, backs off after consecutive failures, discards stale responses, and preserves in-progress edits when a save response arrives. It refuses to send a bearer token over plain HTTP to a non-loopback host, reports RFC 7807 problem details with trace IDs, bounds response sizes, encodes path segments, and sends `Idempotency-Key` on mutations. Tokens stay in memory for the session; an unreadable or empty token file is a startup error rather than a silent unauthenticated fallback.

## 8. HTTP Control Plane API (`axum` on `:8095`)

| Method | Path | Description |
| :--- | :--- | :--- |
| `GET` | `/` | WCAG 2.1 AA four-theme interactive console (`en` / `af` / `zu`) |
| `GET` | `/health`, `/api/v1/health` | Service status, version, `governing_adr`, and ring-buffer count |
| `GET` | `/health/liveness`, `/health/readiness` | Kubernetes / systemd liveness and readiness probes |
| `GET` | `/metrics` | Prometheus metrics (`cordon_profiles_total`, `cordon_audit_events_buffered`, `cordon_audit_events_blocked_total`) |
| `GET` | `/openapi.json` | Machine-readable OpenAPI 3.1.0 specification for all Control Plane routes and RFC 7807 error schemas |
| `GET` | `/api/v1/profiles` | List all 6 universal workload profiles |
| `GET` | `/api/v1/templates` | List all built-in reproducible `Cordonfile` / `Cordonfile.toml` starter templates |
| `GET` | `/api/v1/doctor` | 20-point host kernel LSM, sandbox binary, live gate-confinement, netns, L7, and MicroVM diagnostic report (7 toolchain binaries + `kernel_apparmor_lsm` + `apparmor_aa_exec` + `apparmor_confinement` + `agent_net_netns` + `l7_proxy_ready` + `full_five_gate_ready` + `kernel_tiocsti_disabled` + non-required MicroVM readiness: `kvm_device_accessible`, `tun_device_accessible`, `microvm_vmm_binaries`, `microvm_kernel_images`, `microvm_rootfs_images`, `btrfs_reflink_support`) |
| `GET` | `/api/v1/apparmor/{profile}` | Render AppArmor 4.0 MAC policy for `{profile}` |
| `GET` | `/api/v1/network/{profile}` | Render `ip netns` and `iptables` commands for `{profile}` |
| `GET` | `/api/v1/events?limit=50` | Retrieve recent structured audit telemetry events |
| `GET`/`POST` | `/api/v1/sandboxes` | List or create persisted sandbox definitions |
| `GET`/`PUT`/`DELETE` | `/api/v1/sandboxes/{id}` | Read, update, or delete a sandbox definition |
| `POST` | `/api/v1/sandboxes/{id}/compile` | Compile the stored definition into a 5-gate launch plan |
| `GET` | `/api/v1/sandboxes/{id}/events` | Retrieve sandbox-scoped audit events |
| `POST` | `/api/v1/sandboxes/{id}/run` | Start the stored definition as a managed job |
| `POST` | `/api/v1/sandboxes/{id}/stop` | Stop the active job |
| `GET` | `/api/v1/sandboxes/{id}/status` | Latest job status |
| `GET` | `/api/v1/sandboxes/{id}/logs` | Latest job log tail |
| `POST` | `/api/v1/sandboxes/{id}/snapshots` | Create a named Firecracker snapshot |
| `GET` | `/api/v1/snapshots` | List named snapshots |
| `DELETE` | `/api/v1/snapshots/{name}` | Delete a named snapshot |
| `GET` | `/api/v1/images` | List allowlisted kernel and rootfs images |
| `GET` | `/api/v1/jobs` | List sandbox jobs |
| `POST` | `/api/v1/compile` | Compile deterministic 5-gate `SandboxLaunchPlan` (`Trace-ID` & validated `Idempotency-Key` supported) |
| `POST` | `/api/v1/compile-config` | Compile deterministic 5-gate `SandboxLaunchPlan` directly from a `Cordonfile`, TOML, or JSON config |
| `POST` | `/api/v1/evaluate-l7` | Simulate L7 URL/method/payload policy & secret scan (`Trace-ID` & validated `Idempotency-Key` supported) |

**Remote access is fail-closed.** Loopback binds work without a token. A non-loopback bind refuses to start unless `CORDON_API_TOKEN` or the first line of `CORDON_API_TOKEN_FILE` supplies a bearer token. TLS termination, user identity, roles and tenancy are not built in; remote enterprise deployments must place the service behind an authenticated HTTPS reverse proxy and are not equivalent to local/SSH operation.

`GET /health/readiness` reports control-plane and required host-tool readiness, not proof that AppArmor or live network mediation is effective. Use `/api/v1/doctor` for gate details.

---

## 9. Governance, Design Tokens & Verification Contracts

- **Constitutional Governance**: [`agents.md`](agents.md) defines the repository invariants (zero-trust fail-closed defaults, `unwrap_used`/`expect_used` denied, `<= 400`-line source modules, and zero-em-dash typography). [`design.md`](design.md) defines the multi-surface UI/UX specification (Web Dashboard, Ratatui TUI, and Flutter companion).
- **W3C Design Tokens**: [`tokens/design-tokens.json`](tokens/design-tokens.json) is the single source of truth for the four Cordon theme palettes (Light, Dark, Warm paper, High Contrast) and their semantic tokens, bound into [`flutter_client/lib/src/theme/design_tokens.dart`](flutter_client/lib/src/theme/design_tokens.dart).
- **API & Idempotency Contracts**: `GET /openapi.json` serves the live OpenAPI 3.1.0 contract. Mutating `POST` endpoints validate `Idempotency-Key` headers (rejecting empty, >128-char, or non-ASCII/control-character keys with RFC 7807 `400 Bad Request`).
- **Quality & Coverage Gates**: CI enforces `cargo fmt -- --check`, `cargo clippy --all-targets -- -D warnings`, `cargo deny check`, and `scripts/verify-coverage.sh` (`>= 90%` lines and `>= 88%` regions).
- **Git Hooks (`prek`)**: [`.pre-commit-config.yaml`](.pre-commit-config.yaml) configures `prek` with `pre-commit` checks (formatting, clippy, unit tests, typography, bundle lint, shell syntax, `<= 400`-line file cap) and `pre-push` checks (full test suite, dynamic debug/overflow analysis, `>= 90%` line & `>= 88%` region/branch coverage via [`scripts/verify-coverage.sh`](scripts/verify-coverage.sh), `cargo deny`, and `cargo audit`). Install with `prek install --install-hooks`.
- **E2E & Load Contracts**: [`tests/tea/cordon_api.tea`](tests/tea/cordon_api.tea) (with [`tests/tea/sut.yaml`](tests/tea/sut.yaml)) verifies HTTP endpoints and RFC 7807 errors via Tea; [`tests/pummel/cordon_load.yaml`](tests/pummel/cordon_load.yaml) defines the Pummel/Goose load SLA (`p95 <= 200ms`, `p99 <= 500ms`, `0%` 5xx).

## License

The Cordon engine is licensed under `AGPL-3.0-only` (see [`LICENSE`](LICENSE)). See [`NOTICE.md`](NOTICE.md) and [`LICENSE-PYCENTRIC.md`](LICENSE-PYCENTRIC.md) for scope and commercial distribution terms.
