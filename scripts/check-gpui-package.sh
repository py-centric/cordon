#!/usr/bin/env bash
set -euo pipefail

# Build and install the GPUI workbench into a temporary prefix, then verify the
# binary, desktop entry, icon, and checksum manifest.
root="$(cd "$(dirname "$0")/.." && pwd)"
tmp="$(mktemp -d)"
trap 'rm -rf "${tmp}"' EXIT

USER_INSTALL_ROOT="${tmp}" bash "${root}/scripts/package-dist.sh" gui
test -x "${tmp}/.local/bin/cordon-gpui-client"
test -f "${tmp}/.local/share/applications/cordon-workbench.desktop"
test -f "${tmp}/.local/share/icons/hicolor/scalable/apps/cordon.svg"
grep -q '^Icon=cordon$' "${tmp}/.local/share/applications/cordon-workbench.desktop"
(
    cd "${tmp}/.local/bin"
    sha256sum cordon-gpui-client > SHA256SUMS
    sha256sum -c SHA256SUMS
)
USER_INSTALL_ROOT="${tmp}" bash "${root}/scripts/package-dist.sh" gui-uninstall
test ! -e "${tmp}/.local/bin/cordon-gpui-client"
echo "check-gpui-package: OK"
