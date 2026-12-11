# Changelog

All notable changes to **PyCentric Cordon** (`pycentric-cordon`) are documented in this file. The format follows [Keep a Changelog](https://keepachangelog.com/), and versions follow semantic versioning. The open core is licensed under the GNU Affero General Public License v3 only (see [`LICENSE`](LICENSE) and [`NOTICE.md`](NOTICE.md)); PyCentric-branded distribution packages and excluded works remain under the PyCentric proprietary license (see [`LICENSE-PYCENTRIC.md`](LICENSE-PYCENTRIC.md)).

## [2.0.0] - 2026-12-10 (GA Release)

### Added
- Open-core relicensing: the Cordon engine source, deployment assets, packaging definitions, Flutter client, tests, and operator documentation are now licensed under `AGPL-3.0-only` (new [`LICENSE`](LICENSE)).
- Excluded works remain proprietary and confidential under [`LICENSE-PYCENTRIC.md`](LICENSE-PYCENTRIC.md): `AUDIENCE_MANIFEST.md`, `FEASIBILITY_AND_STRATEGY.md`, `docs/legal/`, `docs/adr/`, `docs/governance/`, `docs/newsletter/`, `docs/PRD.md`, `docs/FLUTTER_UI_UX_SIGNOFF.md`, and `pc.toml` (PyCentric `pc` orchestrator integration).
- PyCentric-branded distribution packages (`pycentric-cordon` `.deb`/`.rpm`/tarball/wheel/Flatpak artifacts) are distributed by PyCentric as copyright owner under the proprietary terms and are not covered by the AGPL grant; trade marks ("PyCentric", "Cordon", `pycentric-cordon`, `org.pycentric`) are not licensed. Full scope map in [`NOTICE.md`](NOTICE.md).
- Contributor governance moved to a GitHub Contributor License Agreement: new [`CLA.md`](CLA.md) (individual and corporate, dual-licensing grant, AI-generated contribution disclosure) and the CLA enforcement workflow [`.github/workflows/cla.yml`](.github/workflows/cla.yml), with contribution rules in [`CONTRIBUTING.md`](CONTRIBUTING.md).
- Open-core compliance hardening: [`LICENSE-PYCENTRIC.md`](LICENSE-PYCENTRIC.md) rewritten as Part A (excluded works) / Part B (commercial EULA for the supported enterprise distribution) with a third-party carve-out; [`CLA.md`](CLA.md) v1.1 (AI warranties, minors, version-bound signing, POPIA terms); `packaging/deb/copyright` (DEP-5) and `packaging/SOURCE_OFFER.txt` (AGPL s.6/s.13 source offer); `GET /api/v1/meta` plus dashboard, TUI, and Flutter legal notices carrying `AGPL-3.0-only` and the Corresponding Source URL.

### Changed
- AGPL s.13/s.5(d) compliance across all network UIs (`/api/v1/meta`, dashboard/TUI/Flutter footers); security disclosure policy re-pointed to private reporting (no UAT channel); internal-only document references in public docs now read "internal (not published)" so a public mirror has no dead links; new public [`docs/OPEN_CORE_FAQ.md`](docs/OPEN_CORE_FAQ.md) and README "Open Core, Licensing & Procurement" section.
- Governance material re-based on the open-core model: `AUDIENCE_MANIFEST.md` and the UAT evaluator stress test retired (probes harvested into `docs/governance/PRE_RELEASE_RED_TEAM_CHECKLIST.md`); feasibility, playbook, sign-off, founder brief, operating cadence, roadmap, and feasibility-claims documents carry OPEN-CORE RESTATEMENT banners and sales-use bans where claims are stale; POPIA processing notice drafted (`docs/legal/src/personal-information-processing-notice.md`); human governance actions tracked in `docs/governance/OPEN_CORE_GOVERNANCE_ACTIONS.md`.
- Release engineering: `scripts/export-public.sh` (squashed, sanitized public export with excluded-path and secret gates) plus `task release:sanitize` / `task release:export`; `scripts/bundle-lint.sh` authority re-pointed to [`NOTICE.md`](NOTICE.md) + [`CONTRIBUTING.md`](CONTRIBUTING.md); hardening-test narration neutralized (CH-01..CH-08 IDs preserved); `tea.db` removed and ignored.

### Removed
- UAT confidentiality and evaluation agreement (`docs/legal/src/uat-confidentiality-evaluation-agreement.md`) and its executed-form artifacts (`docs/legal/pdf/PYC-UAT-2026-001*`) are withdrawn; open-core distribution under `AGPL-3.0-only` and the GitHub CLA supersede the pre-release UAT confidentiality model.

### Security
- Fix netns persistence: the privileged host provisioner no longer uses a private mount namespace that discards its named netns on exit. Unit post-checks verify entry and the host veth. Doctor now tests actual namespace entry and the canonical host IPv4 address instead of trusting an empty placeholder file. `task deploy:network` repairs both services, and full deployment restarts the provisioner to apply updates.
- Fix first-start `cordon-l7.service` failure `209/STDOUT`: defer the audit-file redirect until after systemd creates `LogsDirectory`, retain `0640` JSONL files and journal diagnostics, and wait for the local listener before startup succeeds. `task deploy:l7` repairs an installed unit without repeating full provisioning.
- AppArmor detection distinguishes permission-denied securityfs from an absent profile list, verifies the exact `<profile> (enforce)` label with a harmless transition, and probes the real offline Bubblewrap launch. Workload policy attachment now follows namespace setup and `--cap-drop ALL`, with an enforce-mode guard rechecked immediately before workload exec. AppArmor-enabled hosts report doctor unhealthy when the utility or confinement probe fails, and MicroVM plans require their dedicated `cordon_<slug>_microvm` policy.
- New `deploy/apparmor/install-cordon-policies.sh` renders, syntax-checks, loads, unloads, and verifies the six native `cordon_<slug>` policies and optional `cordon_<slug>_microvm` variants. This removes the need for the generic `agent_shell` fallback when profile-specific MAC rules are required.
- New `cordon config policy --file <config> --output <path>` writes the resolved Gate 4/5 L7 policy JSON without launching a sandbox. New `task deploy:full` runs the complete host provisioning sequence: system-wide install, native and MicroVM AppArmor policy loading, `agent-net` provisioning, L7 policy generation, `cordon-l7.service` startup, and `cordon doctor --strict`.
- Gate 1/5 attestation now reconciles with runtime readiness. Dry-run and REPL plan output use effective gates, so a missing `agent-net` netns or unreachable `10.200.1.1:8080` L7 proxy is reported as an airgap fallback instead of claiming netns or L7 inspection.
- `cordon doctor` grows from 15 to 18 checks with `agent_net_netns`, `l7_proxy_ready`, and `full_five_gate_ready`. The netns and L7 checks are non-required capability checks that expose degraded inspected-launch readiness without making airgapped-only hosts unhealthy. `cordon doctor --strict` exits non-zero unless `full_five_gate_ready` passes for CI and production preflight.
- `MASK_DIR` is implemented as a real enforcement directive: it masks the directory with an empty `tmpfs` overlay inside the sandbox.
- `ALLOW_DOMAIN` / `DENY_DOMAIN` directives are wired to the running L7 enforcement plane (headless `mitmdump`, `cordon-l7.service`).
- Secret scanner covers 6 signature families including fine-grained GitHub token (`github_pat_...`) and AWS temporary key (`ASIA...`) formats, plus URL/query/header scanning and fail-closed enforcement (golden corpus [`tests/golden/l7_corpus.json`](tests/golden/l7_corpus.json)).
- `cordon doctor` reports live AppArmor gate-confinement status (`apparmor_aa_exec`, `apparmor_confinement`) as an 11-point diagnostic.
- Privilege boundary hardening: `agent-sandbox` launches the privileged chain under `sudo /usr/bin/env -i` with absolute binary paths, a validated `cordon.sudoers` policy, and capability-bounded hardened systemd units.
- Control-plane API hardening: optional `CORDON_API_TOKEN` bearer auth, Host-header validation (DNS-rebinding defense), POST rate limits, body-size caps, and security headers (`CSP`, `nosniff`, `X-Frame-Options: DENY`, `Cache-Control: no-store`).
- Evidence hygiene: block events record `secret_fingerprint` (SHA-256 prefix) and `rule_id`, never raw payloads; audit-ring eviction raises a WARNING event instead of silently dropping; REPL history is written `0600` with secret values redacted.
- Terminal hardening: ANSI/OSC/DCS sanitization on rendered untrusted text and forced terminal-state reset after child processes.

### Testing
- New regression suites: `tests/cordon_hardening.rs` (sandbox isolation hardening), `tests/api_security.rs` (HTTP control-plane security), and `tests/golden/l7_corpus.json` (golden L7 secret corpus).

### Documentation
- Documentation-drift remediation across [`README.md`](README.md), [`SECURITY.md`](SECURITY.md), `docs/PRD.md`, [`docs/OPERATIONS_AND_WORKLOAD_GUIDE.md`](docs/OPERATIONS_AND_WORKLOAD_GUIDE.md), `docs/adr/ADR-L0-SEC-02.md`, and `FEASIBILITY_AND_STRATEGY.md`: canonical 5-gate ordering, real profile slugs, corrected `MASK_DIR` semantics, doctor check-count claims, 6-family secret DLP claim, repo-relative links only, and one canonical latency metrics table (`M1`..`M4`) in the ADR.
- New `AUDIENCE_MANIFEST.md` UAT bundle confidentiality control and [`docs/QUICKSTART.md`](docs/QUICKSTART.md) onboarding guide.
- `docs/FLUTTER_UI_UX_SIGNOFF.md` refresh tracked separately (Flutter track).

### Build & CI
- The release tarball `install.sh` now defaults to `PREFIX=/usr`, so `/usr/bin/cordon` matches the shipped systemd units and `/usr/lib/cordon` helper paths. Override `PREFIX` for custom prefixes.
- New `task deps:fetch` (`cargo fetch --locked`) populates the Cargo cache before `--offline` builds. Quickstart now states that `anyhow`, `axum`, and other Rust crates are Cargo dependencies, not Arch/CachyOS packages, and documents `cargo vendor` for fully disconnected hosts.
- New `test-support` feature and `CORDON_APPARMOR_TEST_PROFILE` injection make AppArmor-sensitive tests deterministic on hosts with or without loaded policies. `task test`, `task test:integration`, `task test:contract`, and the CI test/coverage jobs use `agent_shell` as the injected enforce-mode target. The feature is not enabled in production builds.
- New GitHub Actions workflow ([`.github/workflows/ci.yml`](.github/workflows/ci.yml)): rustfmt + clippy lint, Rust and Python test suites, `cargo llvm-cov` coverage gate, best-effort `cargo deny` / `cargo audit` (non-blocking until `deny.toml` exists), and `gitleaks detect --full-history` secret scanning.
- Taskfile repairs: `test:fast` now runs the library-only fast lane (`cargo test --lib`), `test:stress` is rewired to the hardening suite (`tests/cordon_hardening.rs`, `--ignored`), and `validate-docs` uses the repo-local [`scripts/check-emdash.sh`](scripts/check-emdash.sh) instead of a machine-absolute validator path.
- `pc.toml` `minimum_rust` aligned with `Cargo.toml` (`1.89`).
- Added `.gitleaksignore` for verified non-secret test fixtures in test code and golden corpora.

## [Unreleased] - Remediation Wave (2026-10-31)

### Added
- Gate 3.5 MicroVM isolation plane, compile-time preview ([`docs/design/microvm-isolation.md`](docs/design/microvm-isolation.md)): `IsolationBackend` (`native-bwrap`, `qemu-microvm`, `firecracker`, `krun` reserved) and `VmDiskMode` with a validated `MicroVmSpec` (backend/disk-mode matrix, resource bounds, allowlisted image roots, no symlinked image paths, engine-aware rate limits with explicit units).
- `[vm]` / `[vm.rate_limits]` TOML tables and `VM_BACKEND`, `VM_RESOURCES`, `VM_KERNEL`, `VM_ROOTFS`, `VM_SNAPSHOT`, `VM_RATE_LIMIT` Cordonfile directives; `--vm-*` flags on `run` and `inspect-cmd`; optional `vm` object on `POST /api/v1/compile`.
- Plan compiler for QEMU `-M microvm` and the Firecracker API sequence; the VMM runs inside the Gate 1-3 Bubblewrap tail, `/dev/kvm` and `/dev/net/tun` are bound only for MicroVM plans, and native plan JSON is unchanged.
- AppArmor `cordon_<slug>_microvm` variant (`render-apparmor --microvm`); native profiles now explicitly deny `/dev/kvm`. Per-netns `tcvm` tap pool on `10.200.255.0/24` (`render-netns --microvm`).
- `cordon doctor` grows from 11 to 15 checks with non-required MicroVM readiness probes.
- New errors `IncompatibleVmDiskMode`, `UnsafeMicroVmImage`, `UnsupportedVmOption` (HTTP 422) and `MicroVmUnavailable` (HTTP 503, CLI exit code 69). Live MicroVM launch is refused until the guest agent ships.
- Python reference parity (`src/cordon/microvm.py`) checked against the shared fixture `tests/golden/microvm_spec_cases.json`.

### Licensing
- Open-core relicensing: the Cordon engine source, deployment assets, packaging definitions, Flutter client, tests, and operator documentation are now licensed under `AGPL-3.0-only` (new [`LICENSE`](LICENSE)).
- Excluded works remain proprietary and confidential under [`LICENSE-PYCENTRIC.md`](LICENSE-PYCENTRIC.md): `AUDIENCE_MANIFEST.md`, `FEASIBILITY_AND_STRATEGY.md`, `docs/legal/`, `docs/adr/`, `docs/governance/`, `docs/newsletter/`, `docs/PRD.md`, `docs/FLUTTER_UI_UX_SIGNOFF.md`, and `pc.toml` (PyCentric `pc` orchestrator integration).
- PyCentric-branded distribution packages (`pycentric-cordon` `.deb`/`.rpm`/tarball/wheel/Flatpak artifacts) are distributed by PyCentric as copyright owner under the proprietary terms and are not covered by the AGPL grant; trade marks ("PyCentric", "Cordon", `pycentric-cordon`, `org.pycentric`) are not licensed. Full scope map in [`NOTICE.md`](NOTICE.md).
- Contributor governance moved to a GitHub Contributor License Agreement: new [`CLA.md`](CLA.md) (individual and corporate, dual-licensing grant, AI-generated contribution disclosure) and the CLA enforcement workflow [`.github/workflows/cla.yml`](.github/workflows/cla.yml), with contribution rules in [`CONTRIBUTING.md`](CONTRIBUTING.md).
- Open-core compliance hardening: [`LICENSE-PYCENTRIC.md`](LICENSE-PYCENTRIC.md) rewritten as Part A (excluded works) / Part B (commercial EULA for the supported enterprise distribution) with a third-party carve-out; [`CLA.md`](CLA.md) v1.1 (AI warranties, minors, version-bound signing, POPIA terms); `packaging/deb/copyright` (DEP-5) and `packaging/SOURCE_OFFER.txt` (AGPL s.6/s.13 source offer); `GET /api/v1/meta` plus dashboard, TUI, and Flutter legal notices carrying `AGPL-3.0-only` and the Corresponding Source URL.

### Changed
- GPUI workbench remediation: resizable and responsive sandbox/form/monitor panes with persisted ratios, persisted theme/locale/density/font/tab/line-number/soft-wrap settings, a shaped editor with IME composition, mouse caret placement and drag selection, selection highlighting, find/replace, syntax highlighting, word/document motion, redo, and multiline indentation, global job inventory with per-job logs, rendered AppArmor/network policy, service metadata and OpenAPI summary, audit/log filtering, scope selection, pause and copy, explicit snapshot restore-and-run against a captured sandbox identity, session-only connection reconfiguration, sandbox duplication, bulk stop/delete, and a structured Cordonfile builder with server-side validation, normalization, schema loading, and real template content.
- Fix live MicroVM supervisor startup: bind the running Cordon CLI over `/usr/bin/cordon` instead of `/tmp/cordon-vm/bin/cordon`, because the workload AppArmor policy permits execution under `/usr/**` and denies it under `/tmp/**`. The previous path failed with `Permission denied` after a valid enforce-mode transition.
- New `task deploy:microvm` creates the MicroVM image and snapshot roots and installs a system Firecracker binary under `/usr/lib/cordon`, where the workload AppArmor policy permits execution.
- Gate 3.5 provisioning now creates `/var/lib/cordon/kernels` and `/var/lib/cordon/images` as `0755` so the launching user can read them, and `/var/lib/cordon/snapshots` as `0750` for private snapshot data. The kernel fragment now enables `CONFIG_PVH=y`; QEMU must load a compressed `bzImage-microvm`, while Firecracker keeps the uncompressed `vmlinux-microvm`. The previously documented but missing `deploy/microvm/kernel.config` fragment and build guide now ship in the tarball and under `/usr/share/cordon/microvm`, so QEMU qualification no longer depends on an undocumented kernel configuration.
- Control-plane editor and job contracts: `GET /api/v1/jobs/{job_id}`, `GET /api/v1/jobs/{job_id}/logs`, filtered job and audit queries applied before limits, `GET /api/v1/templates/{slug}` real content, and `POST /api/v1/config/validate`, `POST /api/v1/config/normalize`, and `GET /api/v1/config/schema`. Stored jobs materialize lossless JSON and apply saved workspace, quotas, MicroVM, and explicit command precedence consistently with compile.
- Control-plane job execution now preserves the stored configuration format (`cordonfile`, `toml`, `json`) and lets a stored Cordonfile `CMD` apply instead of unconditionally overriding it with the sandbox command field.
- AGPL s.13/s.5(d) compliance across all network UIs (`/api/v1/meta`, dashboard/TUI/Flutter footers); security disclosure policy re-pointed to private reporting (no UAT channel); internal-only document references in public docs now read "internal (not published)" so a public mirror has no dead links; new public [`docs/OPEN_CORE_FAQ.md`](docs/OPEN_CORE_FAQ.md) and README "Open Core, Licensing & Procurement" section.
- Governance material re-based on the open-core model: `AUDIENCE_MANIFEST.md` and the UAT evaluator stress test retired (probes harvested into `docs/governance/PRE_RELEASE_RED_TEAM_CHECKLIST.md`); feasibility, playbook, sign-off, founder brief, operating cadence, roadmap, and feasibility-claims documents carry OPEN-CORE RESTATEMENT banners and sales-use bans where claims are stale; POPIA processing notice drafted (`docs/legal/src/personal-information-processing-notice.md`); human governance actions tracked in `docs/governance/OPEN_CORE_GOVERNANCE_ACTIONS.md`.
- Release engineering: `scripts/export-public.sh` (squashed, sanitized public export with excluded-path and secret gates) plus `task release:sanitize` / `task release:export`; `scripts/bundle-lint.sh` authority re-pointed to [`NOTICE.md`](NOTICE.md) + [`CONTRIBUTING.md`](CONTRIBUTING.md); hardening-test narration neutralized (CH-01..CH-08 IDs preserved); `tea.db` removed and ignored.

### Removed
- UAT confidentiality and evaluation agreement (`docs/legal/src/uat-confidentiality-evaluation-agreement.md`) and its executed-form artifacts (`docs/legal/pdf/PYC-UAT-2026-001*`) are withdrawn; open-core distribution under `AGPL-3.0-only` and the GitHub CLA supersede the pre-release UAT confidentiality model.

### Security
- Fix netns persistence: the privileged host provisioner no longer uses a private mount namespace that discards its named netns on exit. Unit post-checks verify entry and the host veth. Doctor now tests actual namespace entry and the canonical host IPv4 address instead of trusting an empty placeholder file. `task deploy:network` repairs both services, and full deployment restarts the provisioner to apply updates.
- Fix first-start `cordon-l7.service` failure `209/STDOUT`: defer the audit-file redirect until after systemd creates `LogsDirectory`, retain `0640` JSONL files and journal diagnostics, and wait for the local listener before startup succeeds. `task deploy:l7` repairs an installed unit without repeating full provisioning.
- AppArmor detection distinguishes permission-denied securityfs from an absent profile list, verifies the exact `<profile> (enforce)` label with a harmless transition, and probes the real offline Bubblewrap launch. Workload policy attachment now follows namespace setup and `--cap-drop ALL`, with an enforce-mode guard rechecked immediately before workload exec. AppArmor-enabled hosts report doctor unhealthy when the utility or confinement probe fails, and MicroVM plans require their dedicated `cordon_<slug>_microvm` policy.
- New `deploy/apparmor/install-cordon-policies.sh` renders, syntax-checks, loads, unloads, and verifies the six native `cordon_<slug>` policies and optional `cordon_<slug>_microvm` variants. This removes the need for the generic `agent_shell` fallback when profile-specific MAC rules are required.
- New `cordon config policy --file <config> --output <path>` writes the resolved Gate 4/5 L7 policy JSON without launching a sandbox. New `task deploy:full` runs the complete host provisioning sequence: system-wide install, native and MicroVM AppArmor policy loading, `agent-net` provisioning, L7 policy generation, `cordon-l7.service` startup, and `cordon doctor --strict`.
- Gate 1/5 attestation now reconciles with runtime readiness. Dry-run and REPL plan output use effective gates, so a missing `agent-net` netns or unreachable `10.200.1.1:8080` L7 proxy is reported as an airgap fallback instead of claiming netns or L7 inspection.
- `cordon doctor` grows from 15 to 18 checks with `agent_net_netns`, `l7_proxy_ready`, and `full_five_gate_ready`. The netns and L7 checks are non-required capability checks that expose degraded inspected-launch readiness without making airgapped-only hosts unhealthy. `cordon doctor --strict` exits non-zero unless `full_five_gate_ready` passes for CI and production preflight.
- `MASK_DIR` is implemented as a real enforcement directive: it masks the directory with an empty `tmpfs` overlay inside the sandbox.
- `ALLOW_DOMAIN` / `DENY_DOMAIN` directives are wired to the running L7 enforcement plane (headless `mitmdump`, `cordon-l7.service`).
- Secret scanner covers 6 signature families including fine-grained GitHub token (`github_pat_...`) and AWS temporary key (`ASIA...`) formats, plus URL/query/header scanning and fail-closed enforcement (golden corpus [`tests/golden/l7_corpus.json`](tests/golden/l7_corpus.json)).
- `cordon doctor` reports live AppArmor gate-confinement status (`apparmor_aa_exec`, `apparmor_confinement`) as an 11-point diagnostic.
- Privilege boundary hardening: `agent-sandbox` launches the privileged chain under `sudo /usr/bin/env -i` with absolute binary paths, a validated `cordon.sudoers` policy, and capability-bounded hardened systemd units.
- Control-plane API hardening: optional `CORDON_API_TOKEN` bearer auth, Host-header validation (DNS-rebinding defense), POST rate limits, body-size caps, and security headers (`CSP`, `nosniff`, `X-Frame-Options: DENY`, `Cache-Control: no-store`).
- Evidence hygiene: block events record `secret_fingerprint` (SHA-256 prefix) and `rule_id`, never raw payloads; audit-ring eviction raises a WARNING event instead of silently dropping; REPL history is written `0600` with secret values redacted.
- Terminal hardening: ANSI/OSC/DCS sanitization on rendered untrusted text and forced terminal-state reset after child processes.

### Testing
- New regression suites: `tests/cordon_hardening.rs` (sandbox isolation hardening), `tests/api_security.rs` (HTTP control-plane security), and `tests/golden/l7_corpus.json` (golden L7 secret corpus).

### Documentation
- Documentation-drift remediation across [`README.md`](README.md), [`SECURITY.md`](SECURITY.md), `docs/PRD.md`, [`docs/OPERATIONS_AND_WORKLOAD_GUIDE.md`](docs/OPERATIONS_AND_WORKLOAD_GUIDE.md), `docs/adr/ADR-L0-SEC-02.md`, and `FEASIBILITY_AND_STRATEGY.md`: canonical 5-gate ordering, real profile slugs, corrected `MASK_DIR` semantics, doctor check-count claims, 6-family secret DLP claim, repo-relative links only, and one canonical latency metrics table (`M1`..`M4`) in the ADR.
- New `AUDIENCE_MANIFEST.md` UAT bundle confidentiality control and [`docs/QUICKSTART.md`](docs/QUICKSTART.md) onboarding guide.
- `docs/FLUTTER_UI_UX_SIGNOFF.md` refresh tracked separately (Flutter track).

### Build & CI
- The release tarball `install.sh` now defaults to `PREFIX=/usr`, so `/usr/bin/cordon` matches the shipped systemd units and `/usr/lib/cordon` helper paths. Override `PREFIX` for custom prefixes.
- New `task deps:fetch` (`cargo fetch --locked`) populates the Cargo cache before `--offline` builds. Quickstart now states that `anyhow`, `axum`, and other Rust crates are Cargo dependencies, not Arch/CachyOS packages, and documents `cargo vendor` for fully disconnected hosts.
- New `test-support` feature and `CORDON_APPARMOR_TEST_PROFILE` injection make AppArmor-sensitive tests deterministic on hosts with or without loaded policies. `task test`, `task test:integration`, `task test:contract`, and the CI test/coverage jobs use `agent_shell` as the injected enforce-mode target. The feature is not enabled in production builds.
- New GitHub Actions workflow ([`.github/workflows/ci.yml`](.github/workflows/ci.yml)): rustfmt + clippy lint, Rust and Python test suites, `cargo llvm-cov` coverage gate, best-effort `cargo deny` / `cargo audit` (non-blocking until `deny.toml` exists), and `gitleaks detect --full-history` secret scanning.
- Taskfile repairs: `test:fast` now runs the library-only fast lane (`cargo test --lib`), `test:stress` is rewired to the hardening suite (`tests/cordon_hardening.rs`, `--ignored`), and `validate-docs` uses the repo-local [`scripts/check-emdash.sh`](scripts/check-emdash.sh) instead of a machine-absolute validator path.
- `pc.toml` `minimum_rust` aligned with `Cargo.toml` (`1.89`).

## [1.0.0] - 2026-10-21 (hardening sprint merged 2026-10-31)

### Added
- 5-gate sandbox domain engine: `ip netns` + veth (Gate 1), AppArmor 4.0 MAC (Gate 2), Bubblewrap VFS (Gate 3), `iptables` REDIRECT to L7 `mitmproxy` (Gate 4), and bounded `tshark` PCAP ring capture (Gate 5), with hexagonal ports and enforcement compilers.
- Reproducible environment config engine (`Cordonfile`, `Cordonfile.toml`, `cordon.json`) with command groups, directory groups, and starter workload templates.
- CLI control plane with `--json` output, `axum` HTTP API, WCAG 2.1 AA tri-theme web dashboard, `ratatui` TUI, and interactive `crossterm` sandbox REPL with a tmux-style plugin ecosystem.
- Python 3.12 reference control plane, `mitmproxy` policy addon, and host deployment scripts.
- Multi-platform Flutter companion client (Material 3, responsive layouts, ARB localization).
- Multi-distro packaging pipeline (`.tar.gz`, `.deb`, `.rpm`, AppImage, Flatpak) with Bash/Zsh/Fish shell completions.
- Rust integration suites and Python verification tests.
- Governance documentation set (ADR-L0-SEC-02, PRD, security threat model, operations guide) and UAT legal contracts (founder IP assignment deed, confidentiality evaluation agreement).

### Changed
- Relicensed to PyCentric (Pty) Ltd proprietary terms; the proprietary `LICENSE` ships as the Debian copyright file.
- Contact and documentation URLs unified on `pycentric.co.za`.
- Public newsletter article replaces the internal architecture brief.

### Security
- Hardening sprint: Bubblewrap mount guards, terminal session isolation (`--new-session` / `--die-with-parent` TIOCSTI mitigation), fail-closed `ip netns` fallback, IPv6 bypass disable (`net.ipv6` disable + `ip6tables FORWARD -j DROP`), full `mitmproxy` request-body scanning, workspace plugin manifest shadowing fix, and sandbox isolation regression tests.
