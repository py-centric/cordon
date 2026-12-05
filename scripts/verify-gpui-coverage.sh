#!/usr/bin/env bash
set -euo pipefail

# GPUI coverage gate. Rendering, the GPUI event loop, and async action glue need
# a live window and are excluded. State, types, API, form, editor, theme, and
# localization logic stay covered.
root="$(cd "$(dirname "$0")/.." && pwd)"
cd "${root}/gpui_client"
export LLVM_COV="${LLVM_COV:-/usr/sbin/llvm-cov}"
export LLVM_PROFDATA="${LLVM_PROFDATA:-/usr/sbin/llvm-profdata}"
cargo llvm-cov --offline --summary-only \
  --ignore-filename-regex 'src/(main\.rs|ui/(chrome|actions|actions_lifecycle|actions_ui|render|panels|panels_assets|panels_catalog|panels_connection|panels_features|form_view|components)\.rs)' \
  --fail-under-lines 85 --fail-under-regions 75
