# Cordon GPUI Desktop Entry

The native GPUI workbench is a separate crate. Build it with:

```bash
task gui:build
```

Install the user-local desktop entry and binary with:

```bash
bash scripts/package-dist.sh gui
```

This installs:

- `~/.local/bin/cordon-gpui-client`
- `~/.local/share/applications/cordon-workbench.desktop`
- `~/.local/share/icons/hicolor/scalable/apps/cordon.svg`

Remove all three with:

```bash
bash scripts/package-dist.sh gui-uninstall
```

Verify the package into a temporary prefix with `task gui:package`. Run the opt-in desktop soak with `task gui:soak`; it needs `DISPLAY` or `WAYLAND_DISPLAY`.

The workbench connects to `http://127.0.0.1:8095` by default. Set `CORDON_API_URL` and `CORDON_API_TOKEN` in the launching environment when using a different control plane or bearer token.

Flutter remains the mobile, tablet, and web companion client. The GPUI workbench is the desktop operations console.
