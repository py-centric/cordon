# GPUI Desktop Release Qualification

**Applies to**: `gpui_client/` native desktop workbench
**Release scope**: Linux x86_64, X11 and Wayland
**Status**: code-level gates pass; live snapshot restore and QEMU guest boot remain unqualified

## 1. Verified in this environment

- Formatting, strict clippy, unit tests, and interaction tests for the GPUI crate.
- GPUI coverage above the 85% line and 75% region floors.
- Host coverage above the 90% line and 88% region floors.
- Package build, temporary-prefix install, desktop entry, icon, checksum, and uninstall checks.
- Ten-second desktop soak with the workbench connected to a local control plane.
- Live Firecracker boot with the bundled kernel and rootfs, including workload exit propagation.
- QEMU plan reaches kernel boot after removing `-nodefaults` and `x-option-roms=off`.
- Firecracker snapshot API ordering is unit-tested: pause `/vm`, then `PUT /snapshot/create`.

## 2. Release blockers

### Live Firecracker snapshot create and restore

`/var/lib/cordon/snapshots` was not present or writable in the qualification environment, and the privileged provisioning step was deferred. Snapshot creation, restore planning, deletion, and the pause-before-create sequence are implemented and unit-tested, but a real create, restore, workload run, and cleanup cycle has not been demonstrated.

Provision the directory and run the live cycle before claiming snapshot support in a release:

```bash
sudo install -d -o "$USER" -g "$(id -gn)" -m 0750 \
  /var/lib/cordon /var/lib/cordon/snapshots
```

### QEMU guest rootfs

QEMU, virtiofsd, KVM, TAP, and `mke2fs` are present on the qualified host, but no Cordon guest kernel or rootfs image has been built and installed under `/var/lib/cordon/kernels` and `/var/lib/cordon/images`. The available distro kernels boot under `-M microvm` but do not have the required virtio-mmio, virtio-fs, block, filesystem, and console drivers built in, so the guest cannot mount the Cordon rootfs. QEMU remains experimental in the workbench and must not be advertised as production-qualified. Build the kernel from [`deploy/microvm/kernel.config`](../../deploy/microvm/kernel.config) before qualifying QEMU.

The packaged fragment [`deploy/microvm/kernel.config`](../../deploy/microvm/kernel.config) and [`deploy/microvm/README.md`](../../deploy/microvm/README.md) provide the build steps. Firecracker must be installed under `/usr/bin`, `/usr/local/bin`, or `/usr/lib/cordon`; a binary under `~/.local/bin` is masked from the sandbox, and `/tmp` execution is denied by the workload AppArmor policy. A QEMU-qualified kernel needs at least:

- `CONFIG_PVH=y`
- `CONFIG_VIRTIO_MMIO=y`
- `CONFIG_VIRTIO_BLK=y`
- `CONFIG_VIRTIO_CONSOLE=y`
- `CONFIG_EXT4_FS=y`
- `CONFIG_SERIAL_8250=y` and `CONFIG_SERIAL_8250_CONSOLE=y`
- `CONFIG_DEVTMPFS=y`, `CONFIG_PROC_FS=y`, `CONFIG_SYSFS=y`, and `CONFIG_TMPFS=y`

QEMU `-M microvm` must load a compressed `arch/x86/boot/bzImage` with a PVH note. An uncompressed Firecracker-style `vmlinux` without `CONFIG_PVH=y` fails with `Error loading uncompressed kernel without PVH ELF Note`. Install the QEMU image as `/var/lib/cordon/kernels/bzImage-microvm` and keep `vmlinux-microvm` for Firecracker.

Set `CORDON_VM_VERBOSE=1` on the control plane to expose kernel boot logs while qualifying a kernel.

## 3. Qualified operator surface

- Sandbox CRUD, quotas, Cordonfile preview, compile, run, stop, logs, Doctor, events, metrics, templates, profiles, gates, and the L7 simulator.
- Global job inventory with per-job log selection, rendered AppArmor and network policy inspection, and service metadata with OpenAPI summary.
- Audit and log filtering, scope selection, severity and verdict chips, pause controls, filtered JSONL copy, and structured Cordonfile generation with server-side validation, normalization, schema loading, and real template content.
- Resizable sandbox, form, and monitor panes with persisted ratios, double-click reset, keyboard nudges, responsive breakpoints, sandbox duplication, and explicit bulk stop/delete.
- Session-only connection reconfiguration with atomic credential replacement.
- Persisted theme, locale, density, font size, tab width, line numbers, soft wrap, and pane ratios.
- Shaped editor with IME composition, mouse caret placement and drag selection, selection highlighting, find/replace, syntax highlighting, bounded buffers, and line numbers.
- Connection status, server version, health and readiness, refresh backoff, and redacted diagnostics.
- Light, dark, and high-contrast palettes derived from `tokens/design-tokens.json`.
- `en`, `af`, and `zu` locale switching with English fallback.
- Grapheme-aware editing, selection rendering, word and document motion, redo, multiline indentation, and composed-character input.
- Linux desktop packaging with icon, checksum, and uninstall path.

## 4. Out of scope for this release

- macOS and Windows qualification.
- Persistent OS-keyring credentials. Tokens stay in memory for the session or load from an explicit token file.
- QEMU production support.
- Firecracker snapshot restore production support until the live cycle above passes.
