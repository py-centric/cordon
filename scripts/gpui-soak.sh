#!/usr/bin/env bash
set -euo pipefail

# Opt-in desktop soak: run the workbench against a local control plane for a
# bounded duration and fail if resident memory grows past the allowed budget.
root="$(cd "$(dirname "$0")/.." && pwd)"
duration="${1:-${CORDON_SOAK_SECONDS:-60}}"
budget_kib="${CORDON_SOAK_RSS_KIB:-262144}"
port="${CORDON_SOAK_PORT:-18096}"

if [[ -z "${DISPLAY:-}${WAYLAND_DISPLAY:-}" ]]; then
    echo "gpui-soak: no DISPLAY or WAYLAND_DISPLAY; skipping desktop soak"
    exit 0
fi

if [[ ! -x "${root}/gpui_client/target/release/cordon-gpui-client" ]]; then
    (cd "${root}/gpui_client" && cargo build --release --offline --locked)
fi
if [[ ! -x "${root}/target/release/cordon" ]]; then
    (cd "${root}" && cargo build --release --offline --locked)
fi

cleanup() {
    kill "${server}" 2>/dev/null || true
    if [[ -n "${app:-}" ]]; then
        kill "${app}" 2>/dev/null || true
    fi
}
"${root}/target/release/cordon" serve --host 127.0.0.1 --port "${port}" >"${TMPDIR:-/tmp}/gpui-soak-server.log" 2>&1 &
server=$!
trap cleanup EXIT
for _ in $(seq 1 150); do
    curl -fsS "http://127.0.0.1:${port}/health" >/dev/null 2>&1 && break
    sleep 0.2
done

CORDON_API_URL="http://127.0.0.1:${port}" "${root}/gpui_client/target/release/cordon-gpui-client" >"${TMPDIR:-/tmp}/gpui-soak-client.log" 2>&1 &
app=$!
peak=0
for _ in $(seq 1 "${duration}"); do
    if ! kill -0 "${app}" 2>/dev/null; then
        echo "gpui-soak: workbench exited early" >&2
        exit 1
    fi
    rss="$(awk '/VmRSS/ {print $2}' "/proc/${app}/status" 2>/dev/null || echo 0)"
    if (( rss > peak )); then peak="${rss}"; fi
    if (( peak > budget_kib )); then
        echo "gpui-soak: peak RSS ${peak} KiB exceeds ${budget_kib} KiB" >&2
        exit 1
    fi
    sleep 1
done
echo "gpui-soak: OK (${duration}s, peak RSS ${peak} KiB)"
