# Cordon Production Readiness Analysis

**Generated:** 2026-12-11  
**Analyst:** PyCentric Engineering Mastermind  
**Repository:** `cordon-public` (commit: `73c2569c6f0512f49bd820de5e0568ddfcee4d04`)

---

## Executive Summary

Cordon is a **well-architected, security-first Linux sandbox** with a sophisticated 5-gate isolation pipeline, hexagonal architecture, and multiple user interfaces (CLI, TUI, GPUI Desktop, Flutter Companion, Web Dashboard). The codebase demonstrates strong engineering discipline with `#![forbid(unsafe_code)]`, comprehensive clippy rules, and strict coverage gates.

**Overall Readiness: 🟡 CONDITIONAL** - Core engine is production-ready; Desktop GUI and TUI need significant modernization for parity and usability.

---

## Architecture Health (Code Analysis Results)

### Metrics
| Metric | Value | Status |
|--------|-------|--------|
| Rust files analyzed | 87 | ✅ |
| Total LOC (library) | 21,070 | ✅ |
| Modules | 3 (CLI, Lib, Guest) | ✅ |
| Import cycles | 0 | ✅ |
| Cyclomatic complexity hotspots | 6 functions > 25 | ⚠️ |
| Unresolved external imports | 649 | ✅ (expected) |
| Findings | 39 (10 warnings, 29 info) | ⚠️ |

### Complexity Hotspots (Require Refactoring)
| Function | File | Complexity | Lines | Risk |
|----------|------|------------|-------|------|
| `handle_repl_line` | `src/repl/commands.rs` | 64 | 275 | **HIGH** - Main REPL dispatcher, 275 lines |
| `handle_tui_key_event` | `src/tui/input.rs` | 54 | 188 | **HIGH** - TUI input handling monolith |
| `prepare_live_execution_argv_with_runtime` | `src/sandbox/runtime.rs` | 45 | 184 | **MEDIUM** - Critical launch path |
| `apply_cordonfile_directive` | `src/config/cordonfile.rs` | 36 | 109 | **MEDIUM** - Config parsing |
| `build_profile` | `src/config/compiler.rs` | 26 | 78 | **MEDIUM** - Profile compilation |
| `execute_cli` | `src/cli/dispatch.rs` | 26 | 204 | **MEDIUM** - CLI dispatch monolith |

---

## 5-Pillar Feasibility Assessment

### Pillar 1: Market Validation & Moats ✅ STRONG
- **Unique Value Prop:** Zero-unsafe Rust, 5-gate kernel pipeline, L3-L7 inspection
- **Trust Moats:** Automated compliance (AppArmor 4.0), `.git` tamper protection, secret egress guard
- **Target Segments:** AI coding agents, untrusted code execution, supply-chain builds, network audit

### Pillar 2: Financial Architecture & Unit Economics ⚠️ NOT APPLICABLE
- Open core (AGPL-3.0-only); commercial packages proprietary
- No SaaS pricing model in engine repo

### Pillar 3: Technical Architecture ✅ EXCELLENT
| Component | Status | Notes |
|-----------|--------|-------|
| Hexagonal ports | ✅ | Clean separation: ProfileCatalog, SandboxCompiler, AppArmorCompiler, NetnsCompiler, L7PolicyEvaluator, AuditSink |
| Domain types | ✅ | Validated newtypes (`CanonicalPath`, `ZarCents`), exhaustive enums |
| 5-Gate pipeline | ✅ | ip netns → AppArmor → Bubblewrap → L7 mitmproxy → tshark PCAP |
| MicroVM (Gate 3.5) | 🟡 | QEMU/Firecracker supervisor implemented; virtio-fs live workspace; snapshot restore |
| Control Plane API | ✅ | axum + tokio, OpenAPI 3.1, Idempotency-Key, RFC 7807 errors, rate limiting |
| Persistence | 🟡 | File-based (`sandboxes.json`); no SQL; single-node only |

### Pillar 4: Spatial/Operational Corridors ✅ NOT APPLICABLE
- Network namespace isolation provides corridor-like separation

### Pillar 5: Legal/Regulatory/Tax ✅ STRONG
- AGPL-3.0-only with clear open core boundary (NOTICE.md, LICENSE-PYCENTRIC.md)
- POPIA-ready: minor data processing (Section 35), Information Officer registration
- VAT agency status (SARS Section 54(1)) documented

---

## Interface Parity Analysis

### CLI → Control Plane API Coverage
| CLI Command | API Endpoint | Status |
|-------------|--------------|--------|
| `cordon run` | `POST /api/v1/sandboxes/{id}/run` | ✅ |
| `cordon shell` | `POST /api/v1/sandboxes/{id}/run` (bash) | ✅ |
| `cordon repl` | N/A (interactive) | ❌ |
| `cordon inspect-cmd` | `POST /api/v1/compile` | ✅ |
| `cordon config *` | `GET/POST /api/v1/templates`, `POST /api/v1/compile-config` | ✅ |
| `cordon groups` | N/A (static data) | ⚠️ |
| `cordon plugin *` | N/A | ❌ |
| `cordon render-apparmor` | `GET /api/v1/apparmor/{profile}` | ✅ |
| `cordon render-netns` | `GET /api/v1/network/{profile}` | ✅ |
| `cordon evaluate-url` | `POST /api/v1/evaluate-l7` | ✅ |
| `cordon doctor` | `GET /api/v1/doctor` | ✅ |
| `cordon vm *` | `GET/POST /api/v1/snapshots`, `GET /api/v1/images` | 🟡 Partial |
| `cordon tui` | N/A (local only) | ❌ |

### Desktop GUI (GPUI) Feature Gaps
| Feature | CLI | API | GPUI | Flutter | Gap |
|---------|-----|-----|------|---------|-----|
| Sandbox CRUD | ✅ | ✅ | ✅ | ❌ | Flutter missing |
| Job management | ✅ | ✅ | ✅ | ✅ | - |
| Snapshots | ✅ | ✅ | ✅ | ❌ | Flutter missing |
| Images | ✅ | ✅ | ✅ | ❌ | Flutter missing |
| L7 Simulator | ✅ | ✅ | ✅ | ✅ | - |
| Config Builder | ❌ | ✅ | ✅ | ✅ | CLI missing |
| MicroVM Config | ✅ | ✅ | 🟡 | ❌ | Incomplete in GPUI/Flutter |
| Doctor | ✅ | ✅ | ✅ | ❌ | Flutter missing |
| Themes | ✅ | ✅ | ✅ | ✅ | - |
| i18n (en/af/zu) | ❌ | ✅ | ✅ | ✅ | CLI missing |

### TUI Feature Gaps
| Feature | Status | Notes |
|---------|--------|-------|
| Profile selection | ✅ | 6 profiles |
| Config selection | ✅ | From `./configs` |
| Group toggling | ✅ | Command + directory groups |
| Launch actions | ✅ | Shell, REPL, Custom, Config |
| Net mode cycling | ✅ | Auto/Airgap/Direct |
| Theme cycling | ✅ | 11 built-in themes |
| Telemetry view | ✅ | 25 events, scrollable |
| **Sandbox CRUD** | ❌ | **Major gap - read-only** |
| **MicroVM lifecycle** | ❌ | **Major gap** |
| **Snapshots/Images** | ❌ | **Major gap** |
| **Job management** | ❌ | **Major gap** |
| **L7 simulator** | ❌ | **Major gap** |

---

## Security Hardening Assessment (CH-01..CH-08)

| Invariant | Status | Evidence |
|-----------|--------|----------|
| CH-01: Zero unsafe code | ✅ | `#![forbid(unsafe_code)]` in Cargo.toml |
| CH-02: CanonicalPath enforcement | ✅ | `CanonicalPath` newtype, physical realpath |
| CH-03: Workspace RW mount denial | ✅ | `CordonError::UnsafeWorkspaceMount` |
| CH-04: `.git` RO overlay | ✅ | Automatic `--ro-bind-try` for `.git` |
| CH-05: Secret egress scanning | ✅ | 6 signature families, SHA-256 fingerprinting |
| CH-06: Mutating verb guard | ✅ | `UNAUTHORIZED_MUTATING_METHOD` verdict |
| CH-07: AppArmor enforce-mode | ✅ | Launcher guard, `aa-exec` transition verify |
| CH-08: MicroVM fail-closed | ✅ | Dedicated `cordon_<slug>_microvm` policy |

---

## Quality Gates Status

| Gate | Command | Status | Threshold |
|------|---------|--------|-----------|
| Format | `cargo fmt -- --check` | ✅ | - |
| Clippy | `cargo clippy --all-targets -- -D warnings` | ✅ | `-D warnings` |
| Line coverage | `scripts/verify-coverage.sh` | 🟡 | ≥ 90% |
| Region coverage | `scripts/verify-coverage.sh` | 🟡 | ≥ 88% |
| Cargo deny | `cargo deny check` | ✅ | - |
| Cargo audit | `cargo audit` | ✅ | - |
| File size | `scripts/check-file-size.sh` | ✅ | ≤ 400 lines |
| Em-dash check | `scripts/check-emdash.sh` | ✅ | Zero em-dashes |

---

## Critical Production Blockers

### 1. **No Multi-Node/HA Support** 🔴
- Single-file JSON persistence (`sandboxes.json`)
- No distributed locking, no leader election
- Control Plane binds to single host:port

### 2. **GPUI Desktop Incomplete** 🟡
- MicroVM lifecycle UI partial (no kernel/rootfs management UI)
- No snapshot creation progress details
- No image management (upload, validate, delete)
- No config builder for MicroVM specs
- No L7 policy editor (read-only simulator)

### 3. **TUI is Read-Only Dashboard** 🟡
- Cannot create/update/delete sandboxes
- Cannot manage MicroVMs, snapshots, images
- Cannot view/manage jobs
- No L7 simulator

### 4. **Flutter Companion Missing Core Features** 🔴
- No sandbox CRUD
- No job management
- No snapshots/images
- No doctor
- No MicroVM config

### 5. **Complexity Hotspots** 🟡
- 6 functions exceed complexity thresholds
- REPL dispatcher (275 lines) and TUI input handler (188 lines) are maintenance risks

### 6. **No Authentication/Authorization in API** 🔴
- Bearer token only (loopback vs non-loopback)
- No user identity, roles, tenancy
- Remote deployments require external reverse proxy

---

## Phased Rebuild Plan

### Phase 1: Foundation (Weeks 1-2) ✅ **START HERE**
**Goal:** Modernize GPUI desktop with Material 3 + Liquid Glass design, full CLI parity for sandbox CRUD

| Task | Description | Deliverable |
|------|-------------|-------------|
| 1.1 | Design token integration from `tokens/design-tokens.json` | GPUI theme system with Material 3 semantics |
| 1.2 | Liquid Glass shader effects (blur, translucency, specular) | Custom GPUI shaders for glass panels |
| 1.3 | Responsive layout (4-tier: compact/medium/expanded/ultra-wide) | Adaptive sidebar/rail/bar navigation |
| 1.4 | Sandbox CRUD: Create, Read, Update, Delete with forms | Full sandbox lifecycle management |
| 1.5 | Sandbox run/stop/status/logs integration | Job control from GUI |
| 1.6 | "Built by PyCentric" footer attribution | Brand compliance |

### Phase 2: MicroVM & Advanced Ops (Weeks 3-4)
**Goal:** Complete MicroVM lifecycle management in desktop

| Task | Description | Deliverable |
|------|-------------|-------------|
| 2.1 | Kernel/Rootfs image management (list, validate, delete) | Image inventory panel |
| 2.2 | Snapshot create/restore/delete with progress | Snapshot lifecycle panel |
| 2.3 | MicroVM config builder (backend, disk_mode, vcpus, memory) | Visual MicroVM spec editor |
| 2.4 | L7 Policy Editor (read-write, not just simulator) | Policy authoring UI |
| 2.5 | Doctor diagnostics with remediation hints | Interactive doctor panel |

### Phase 3: TUI Modernization (Weeks 5-6)
**Goal:** btop/astronvim-style TUI with full CLI parity

| Task | Description | Deliverable |
|------|-------------|-------------|
| 3.1 | Ratatui layout: header, sidebar, main, footer | Modern TUI chrome |
| 3.2 | Vim-style navigation (j/k, g/G, Ctrl-f/b) | Power-user keybindings |
| 3.3 | Sandbox CRUD in TUI | Create/edit/delete sandboxes |
| 3.4 | MicroVM management in TUI | Images, snapshots, configs |
| 3.5 | Job control (run, stop, logs, follow) | Process management |
| 3.6 | L7 simulator in TUI | Policy testing |
| 3.7 | Theme system (11 themes + custom) | Visual parity with GUI |
| 3.8 | PyCentric attribution in footer | Brand compliance |

### Phase 4: Flutter Parity (Weeks 7-8)
**Goal:** Feature parity across all three UIs

| Task | Description | Deliverable |
|------|-------------|-------------|
| 4.1 | Sandbox CRUD in Flutter | Mobile/Tablet/Desktop sandbox management |
| 4.2 | Job management | Run/stop/logs on mobile |
| 4.3 | Snapshots/Images | MicroVM asset management |
| 4.4 | Doctor diagnostics | Health checks on all platforms |
| 4.5 | MicroVM config builder | Visual spec editor |

### Phase 5: Platform Hardening (Weeks 9-10)
**Goal:** Production-grade operational readiness

| Task | Description | Deliverable |
|------|-------------|-------------|
| 5.1 | Refactor complexity hotspots | Extract helpers, reduce cyclomatic complexity |
| 5.2 | SQLite persistence option | Multi-process safe storage |
| 5.3 | API authentication/authorization | JWT, roles, tenancy |
| 5.4 | Distributed locking | Multi-node HA ready |
| 5.5 | Comprehensive integration tests | E2E CLI/API/GUI/TUI parity |

---

## Risk Register

| Risk | Likelihood | Impact | Mitigation |
|------|------------|--------|------------|
| GPUI Liquid Glass shaders unstable on Wayland | Medium | High | Fallback to opaque panels; test on X11 + Wayland |
| TUI refactor breaks existing keybindings | High | Medium | Maintain legacy keybinding mode; gradual migration |
| Flutter desktop performance on Linux | Low | Medium | Profile GPU usage; optimize repaint boundaries |
| MicroVM UI complexity overwhelms users | Medium | High | Progressive disclosure; wizard-style builders |
| API auth breaks existing integrations | High | High | Feature flag; backward compatibility mode |

---

## Success Criteria

| Criterion | Target |
|-----------|--------|
| CLI ↔ API ↔ GUI ↔ TUI ↔ Flutter parity | 100% for sandbox CRUD, jobs, MicroVM |
| GPUI frame time (idle) | < 2ms |
| GPUI frame time (active) | < 8ms |
| TUI startup latency | < 100ms |
| Zero em-dashes in all deliverables | Enforced by `check-emdash.sh` |
| Line coverage | ≥ 90% |
| Region coverage | ≥ 88% |
| File size limit | ≤ 400 lines |

---

## Architecture Diagram

See `/tmp/cordon-arch.html` for interactive architecture diagram showing:
- Component boundaries (CLI, API, Core, Security, UI, Infra)
- Data flows and sync/async boundaries
- Source-referenced components with file/line mapping

---

## Next Steps

1. **Immediate:** Begin Phase 1.1 - GPUI Material 3 theme system with design tokens
2. **Week 1:** Complete GPUI sandbox CRUD with Liquid Glass panels
3. **Week 2:** Job control integration, PyCentric footer
4. **Review:** End of Phase 1 demo to stakeholders

---

*This analysis was generated using Archify code analysis (39 findings, 0 cycles, 6 complexity hotspots) and manual architectural review against the PyCentric Feasibility Study 5-Pillar Methodology.*