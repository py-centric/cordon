# Cordon GPUI Sandbox Workbench

Native desktop client for the Cordon control plane, built with `gpui-ce`.

## Features

- List, create, edit, delete, compile, run, and stop persisted sandbox definitions.
- Full MicroVM form: backend, vCPUs, memory, disk mode, kernel image, rootfs image, snapshot name, and disk/network rate limits.
- Explicit clear controls for quotas, Cordonfile content, and the MicroVM block, so updates never silently keep stale state.
- Reusable text editor with cursor movement, selection, copy/paste, cut, undo, Home/End, and multiline Cordonfile editing.
- Profile, backend, disk-mode, config-format, image, and snapshot pickers.
- 5 second polling for health, readiness, metrics, jobs, events, snapshots, and images.
- Parsed Doctor checks, audit event rows, job status, log tail, and plan gates.
- Named Firecracker snapshot creation, restore configuration, and deletion.
- Delete and discard-edit confirmation dialogs, unsaved-change tracking, and selection by sandbox id.
- Bearer token support through `CORDON_API_TOKEN` or `CORDON_API_TOKEN_FILE`.

## Run

```bash
# Terminal 1: start the control plane
cordon serve --host 127.0.0.1 --port 8095

# Terminal 2: launch the workbench
CORDON_API_URL=http://127.0.0.1:8095 cargo run --offline
```

The client stores nothing locally. Sandbox definitions, jobs, and snapshots live in the control plane. Live MicroVM launch requires the host KVM, VMM, kernel, rootfs, and snapshot prerequisites described in the main README.

Snapshot creation writes to `/var/lib/cordon/snapshots`, so the control plane must have write access to that directory. A snapshot job boots the guest, pauses Firecracker, and writes `vm.snap` and `vm.mem`.

## Checks

```bash
cargo check --offline
cargo test --offline
cargo clippy --all-targets --offline -- -D warnings
cd .. && task gui:coverage
```
