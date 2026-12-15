# Cordon GPUI Sandbox Workbench

Native desktop client for the Cordon control plane, built with upstream Zed `gpui` and `gpui_platform` pinned to `a3ce8d5e88e35697b2ba1cf9cb3c6816089b8281` under Apache-2.0.

## Features

- List, create, edit, delete, compile, run, and stop persisted sandbox definitions.
- Full MicroVM form: backend, vCPUs, memory, disk mode, kernel image, rootfs image, snapshot name, and disk/network rate limits.
- Explicit clear controls for quotas, Cordonfile content, and the MicroVM block, so updates never silently keep stale state.
- Shaped text editor with grapheme-aware cursor movement, native IME composition, mouse caret placement and drag selection, selection highlighting, copy/paste/cut, undo/redo, word and document motion, find/replace, syntax highlighting, line numbers, soft wrap, and bounded buffers.
- Profile, backend, disk-mode, config-format, image, and snapshot pickers.
- Five-gate explainer, L7 policy simulator with presets, and arbitrary Cordonfile launch-plan preview.
- Operator console parity for Simulator, Profiles, Launch plan, and Activity: explicit profile selection, plain-language verdicts, preview-only and in-memory disclosures, and explicit loading, empty, error, and unavailable states.
- Light, dark, warm paper, and high-contrast themes plus `en`, `af`, and `zu` locale switching.
- Accessibility roles and labels on buttons, tabs, fields, and sandbox rows.
- One in-flight refresh with bounded exponential backoff; stale responses are discarded.
- Keyboard navigation across sandbox and simulator fields, `Ctrl+Tab` field cycling, `Ctrl+PageUp`/`Ctrl+PageDown` monitor cycling, and `Enter`/`Escape` confirmation handling.
- 5 second polling for health, readiness, metrics, jobs, events, snapshots, and images.
- Parsed Doctor checks, audit event rows, job status, log tail, and plan gates.
- Global job inventory with per-job log selection, rendered AppArmor and network policy inspection, and service metadata with OpenAPI summary.
- Audit and log filtering, scope selection, severity and verdict chips, pause controls, filtered JSONL copy, and typed job inventory.
- Structured Cordonfile builder for mounts, masks, environment, domains, binaries, groups, and commands, with server-side validation, normalization, schema loading, and real template content.
- Resizable sandbox, form, and monitor panes with double-click reset, persisted ratios, keyboard nudges, responsive breakpoints, and explicit bulk stop/delete and sandbox duplication.
- Persisted workbench settings for theme, locale, density, font size, tab width, line numbers, soft wrap, and pane ratios.
- Named Firecracker snapshot creation with a dedicated output-name field, explicit restore-and-run confirmation against the captured sandbox identity, job progress, and deletion.
- Delete and discard-edit confirmation dialogs, unsaved-change tracking, and selection by sandbox id.
- Bearer token support through `CORDON_API_TOKEN` or `CORDON_API_TOKEN_FILE`.
- Refuses to send a bearer token over plain HTTP to a non-loopback host.
- RFC 7807 problem details with trace IDs, bounded response sizes, path-segment encoding, and `Idempotency-Key` on mutations.
- Connection panel with session-only URL and bearer-token reconfiguration, auth mode, server version, health/readiness, poll state, a test action, and redacted diagnostics copied to the clipboard. Credentials are never persisted or included in diagnostics.
- Branded desktop icon, checksum verification, a temporary-prefix package check, an uninstall path, and an opt-in RSS soak harness.

## Run

```bash
# Terminal 1: start the control plane
cordon serve --host 127.0.0.1 --port 8095

# Terminal 2: launch the workbench
CORDON_API_URL=http://127.0.0.1:8095 cargo run --offline

# Or build and install the desktop binary, launcher, and icon
task gui:build
bash scripts/package-dist.sh gui

# Verify the package into a temporary prefix
task gui:package

# Opt-in desktop soak (needs DISPLAY or WAYLAND_DISPLAY)
task gui:soak
```

Sandbox definitions, jobs, and snapshots live in the control plane. The client persists only non-secret workbench preferences to `$XDG_CONFIG_HOME/cordon/gpui.json`, `~/.config/cordon/gpui.json`, or the path in `CORDON_GPUI_CONFIG`. Tokens and audit contents are never written. Flutter remains the mobile, tablet, and web companion client; GPUI is the desktop operations console. Live MicroVM launch requires the host KVM, VMM, kernel, rootfs, and snapshot prerequisites described in the main README.

Snapshot creation writes to `/var/lib/cordon/snapshots`, so the control plane must have write access to that directory. A snapshot job boots the guest, pauses Firecracker, and writes `vm.snap` and `vm.mem`.

## Connection and credentials

- `CORDON_API_URL` defaults to `http://127.0.0.1:8095`.
- `CORDON_API_TOKEN` or `CORDON_API_TOKEN_FILE` supplies a bearer token. An unreadable or empty token file is a startup error; the client never falls back to an unauthenticated connection.
- Tokens are held in memory for the session and are never persisted.
- `CORDON_GPUI_CONFIG` overrides the workbench settings path. Settings contain theme, locale, density, font size, tab width, line numbers, soft wrap, and pane ratios only.
- A bearer token is refused over plain HTTP unless the host is loopback. Use HTTPS for remote control planes.
- API errors are rendered as RFC 7807 problem details with the server trace ID. Tokens are redacted from diagnostics.

## Support

- Linux x86_64 on X11 and Wayland is the qualified desktop target.
- macOS and Windows are not qualified for this release.
- Firecracker is the qualified MicroVM backend. QEMU MicroVM remains experimental because the available kernels lack built-in virtio-blk, virtio-console, and ext4; see [`docs/design/gpui-release-qualification.md`](../docs/design/gpui-release-qualification.md) for the required kernel features.
- Live Firecracker snapshot create and restore are release blockers until the privileged snapshot directory is provisioned and the create, restore, run, and cleanup cycle passes.
- Flutter remains the mobile, tablet, and web companion; the TUI remains independent.

## Checks

```bash
cargo check --offline
cargo test --offline
cargo clippy --all-targets --offline -- -D warnings
cd .. && task gui:coverage
```
