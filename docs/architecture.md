# Cordon Architecture (pycentric-cordon v2.0.0)

## System Overview

Cordon is the L0 foundations layer zero-unsafe Rust Linux execution sandbox. It compiles declarative Cordonfile and TOML workload profiles into a 5-gate confinement pipeline (AppArmor, bubblewrap-style device/socket/env isolation, network namespace, L3-L7 egress inspection, and an optional MicroVM fail-closed boundary). A single axum Control Plane on port 8095 serves the OpenAPI 3.1.0 contract (`/openapi.json`, mirrored at `docs/api/openapi.json`), while an L7 MITM proxy at `10.200.1.1:8080` inspects all sandbox egress. The project is dual-licensed (AGPL-3.0-only plus PyCentric commercial terms) and ships two binaries: `cordon` and `cordon-guest-init`.

Verified layout: the workspace is a single Cargo crate rooted at `src/` (no `crates/` workspace members), with separate client crates in `gpui_client/` and `flutter_client/`, workload profiles in `configs/`, and host integration assets in `deploy/`.

```mermaid
flowchart TD
    subgraph Surfaces["Operator surfaces"]
        CLI["cordon CLI (rust-clap)"]
        TUI["TUI (ratatui + crossterm)"]
        DASH["axum web dashboard (src/dashboard)"]
        GPUI["gpui_client/ GPUI desktop"]
        FLUT["flutter_client/"]
    end

    subgraph Host["Host control plane"]
        API["src/api axum Control Plane :8095"]
        ENGINE["Cordonfile engine (src/config, src/profiles)"]
        GATES["src/sandbox 5-gate confinement"]
        AA["AppArmor (src/apparmor.rs, deploy/apparmor/)"]
        NET["Sandbox net (deploy/net/, dnsmasq)"]
        MVM["src/microvm fail-closed boundary"]
    end

    subgraph SbxNet["Sandbox network 10.200.1.0/24"]
        PROXY["L7 MITM proxy 10.200.1.1:8080"]
        GUEST["cordon-guest-init workload"]
    end

    MITMWEB["mitmweb inspection UI :8081 (host only)"]
    CFG["configs/ Cordonfile.* and *.cordon.toml"]
    QA["Tea E2E + Pummel load tests :8787"]

    CLI --> API
    TUI --> API
    DASH --> API
    GPUI --> API
    FLUT --> API
    QA -->|"HTTP contract tests"| API
    CFG --> ENGINE
    ENGINE --> GATES
    GATES --> AA
    GATES --> NET
    GATES --> MVM
    GATES --> GUEST
    GUEST -->|"all egress L3-L7"| PROXY
    PROXY --> MITMWEB
```

Port map (verified in `src/cli/commands.rs`, `src/sandbox/gates.rs`, `src/profiles.rs`, `deploy/net/setup-sandbox-net.sh`, `tests/tea/sut.yaml`):

| Port | Role | Binding |
|------|------|---------|
| 8080 | L7 MITM egress proxy (`L7_PROXY_ADDR`) | 10.200.1.1 inside sandbox net |
| 8081 | mitmweb inspection UI | host loopback, blocked from sandbox |
| 8095 | axum Control Plane default (`cordon serve`) | 127.0.0.1 loopback |
| 8787 | Tea E2E / Pummel test server instance | 127.0.0.1 loopback |

## Runtime Flow

```mermaid
sequenceDiagram
    participant Op as Operator (CLI/TUI/GPUI)
    participant API as Control Plane :8095 (src/api)
    participant Eng as Cordonfile engine (src/config)
    participant Gates as 5-gate sandbox (src/sandbox)
    participant Guest as cordon-guest-init
    participant L7 as L7 proxy 10.200.1.1:8080
    participant Policy as l7_policy + l7_proxy

    Op->>API: POST /api/v1/compile (Idempotency-Key)
    API->>Eng: Load configs/*.cordon.toml / Cordonfile
    Eng-->>API: Compiled profile (RFC 7807 on error)
    Op->>API: POST /api/v1/run profile
    API->>Gates: Apply gates (AppArmor, netns, devices, env)
    Gates->>Guest: Spawn confined workload
    Guest->>L7: Egress request (L3-L7 interception)
    L7->>Policy: Evaluate URL against allow/deny rules
    alt Allowed
        Policy-->>L7: Permit
        L7-->>Guest: Upstream response
    else Denied
        Policy-->>L7: Block (fail closed)
        L7-->>Guest: Deny + audit event
    end
    Guest-->>Gates: Exit status
    Gates-->>API: Result + tracing telemetry
    API-->>Op: JSON result / openapi.json contract
```

Tea E2E (`tests/tea/sut.yaml`) and Pummel load scenarios (`tests/pummel/cordon_load.yaml`) exercise the same API surface against a server on `127.0.0.1:8787`, hitting `/health/liveness`, `/openapi.json`, `/api/v1/profiles`, `/api/v1/compile`, and `/api/v1/evaluate-l7`.

## Directory Structure

```text
cordon/
├── Cargo.toml / Cargo.lock      # single crate: bins cordon, cordon-guest-init
├── pc.toml / Taskfile.yml       # PyCentric project manifest, task runner
├── deny.toml / sut.yaml         # cargo-deny policy, Tea system-under-test
├── configs/                     # workload profiles
│   ├── Cordonfile.antigravity / Cordonfile.opencode / Cordonfile.python
│   └── *.cordon.toml            # rust-cargo, node-vite-react, flutter-dart,
│                                # python-sandbox, package-build, webcrawler-untrusted,
│                                # sovereign-zero-google, tea-pummel-runner, ...
├── src/
│   ├── api/                     # axum Control Plane :8095, OpenAPI 3.1.0
│   ├── bin/cordon_guest_init.rs # in-sandbox init binary
│   ├── cli/                     # clap commands (serve default port 8095)
│   ├── config/ + profiles.rs    # Cordonfile engine, 6 universal workload profiles
│   ├── sandbox/ (gates.rs)      # 5-gate confinement, L7_PROXY_ADDR 10.200.1.1:8080
│   ├── l7_policy/ + l7_proxy/   # URL evaluation, MITM inspection
│   ├── apparmor.rs / network.rs / ports.rs
│   ├── microvm/                 # fail-closed MicroVM boundary
│   ├── dashboard/ + tui/        # axum web dashboard, ratatui TUI
│   ├── domain/ + groups/ + plugins/
│   └── repl/ + repl_editor/     # interactive agent shell
├── gpui_client/                 # standalone GPUI desktop client crate
├── flutter_client/              # Flutter multi-platform client
├── deploy/
│   ├── Containerfile / cordon-control.container   # container + quadlet unit
│   ├── apparmor/                # policies + install-cordon-policies.sh
│   ├── bin/                     # agent-sandbox, agent-shell, cordon.sudoers
│   ├── microvm/                 # kernel.config, isolation design
│   ├── net/                     # dnsmasq-cordon.conf, setup-sandbox-net.sh
│   └── tests/verify_sandbox_tv.sh
├── docs/                        # QUICKSTART, OPERATIONS_AND_WORKLOAD_GUIDE,
│   └── api/openapi.json         # design/, ga-evidence/
├── tests/ (tea/, pummel/)       # E2E + load suites against :8787
├── loadtests/ + examples/ + scripts/ + packaging/ + plugins/
└── tea.db*                      # Tea suite state (SQLite)
```

## Dependencies & Surfaces

### Core Rust dependencies (Cargo.toml)

| Concern | Crates |
|---------|--------|
| Async runtime / HTTP | tokio, axum, hyper, hyper-util, http-body-util |
| CLI / TUI | clap, clap_complete, ratatui, crossterm |
| Serialization / config | serde, serde_json, regex, base64, chrono, uuid |
| System / confinement | nix (namespaces, mounts, seccomp-adjacent syscalls) |
| Errors / observability | anyhow, thiserror, tracing |

No `unsafe` code posture; supply chain gated by `cargo deny` (`deny.toml`) and `cargo audit` via Taskfile/prek hooks.

### Product surfaces (pc_surfaces)

| Surface | Status | Implementation |
|---------|--------|----------------|
| CLI | active | rust-clap (`src/cli`, bin `cordon`) |
| TUI | active | ratatui + crossterm (`src/tui`) |
| UI | active | axum web dashboard (`src/dashboard`), GPUI (`gpui_client/`), Zed integration, Flutter (`flutter_client/`) |
| MCP | none | not exposed |

### External integration surfaces

- HTTP Control Plane :8095 with OpenAPI 3.1.0 (`docs/api/openapi.json`), Idempotency-Key validation, RFC 7807 problem details.
- L7 egress evaluation endpoint (`/api/v1/evaluate-l7`) and MITM proxy :8080 with host-only mitmweb UI :8081.
- Host confinement assets: AppArmor 4.0 policies (`deploy/apparmor/`), sandbox netns + dnsmasq (`deploy/net/`), sudoers-scoped `agent-shell`/`agent-sandbox` wrappers, MicroVM kernel config (`deploy/microvm/`).
- Quality gates: Tea E2E and Pummel load tests on :8787, GA evidence artifacts in `docs/ga-evidence/`.
- Licensing surface: AGPL-3.0-only community license plus `LICENSE-PYCENTRIC.md` commercial terms, CLA required for contributions.
