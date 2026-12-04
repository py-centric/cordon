#!/usr/bin/env bash
# Validate the shipped man page and tldr page structure.
set -euo pipefail

cd "$(dirname "$0")/.."

man_page="docs/man/cordon.1"
if [[ ! -s "${man_page}" ]]; then
    echo "check-man-tldr: missing ${man_page}" >&2
    exit 1
fi
if ! grep -q '^\.TH CORDON 1' "${man_page}"; then
    echo "check-man-tldr: ${man_page} has no CORDON(1) header" >&2
    exit 1
fi
if command -v man >/dev/null 2>&1; then
    MANPAGER=cat man --warnings -l "${man_page}" >/dev/null
fi

shopt -s nullglob
pages=(docs/tldr/*.md)
if [[ ${#pages[@]} -eq 0 ]]; then
    echo "check-man-tldr: no tldr pages found" >&2
    exit 1
fi
for page in "${pages[@]}"; do
    if ! head -n 1 "${page}" | grep -q '^# '; then
        echo "check-man-tldr: ${page} has no title" >&2
        exit 1
    fi
    if ! grep -q '^> ' "${page}"; then
        echo "check-man-tldr: ${page} has no description" >&2
        exit 1
    fi
    if ! grep -q '^`' "${page}"; then
        echo "check-man-tldr: ${page} has no examples" >&2
        exit 1
    fi
done

echo "check-man-tldr: OK (${#pages[@]} tldr page(s) and man page)"
