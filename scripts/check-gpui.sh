#!/usr/bin/env bash
set -euo pipefail

# Static gate for the separate GPUI desktop crate. The root hooks run Cargo in
# the host workspace, so this script keeps the workbench under the same rules.
root="$(cd "$(dirname "$0")/.." && pwd)"
cd "${root}/gpui_client"
cargo fmt -- --check
cargo clippy --all-targets --offline -- -D warnings
cargo test --offline
