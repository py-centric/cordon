#!/usr/bin/env bash
# =============================================================================
# PyCentric Cordon AppArmor Policy Installer
#
# Renders and loads the per-profile Cordon AppArmor policies so Cordon prefers
# cordon_<slug> (and cordon_<slug>_microvm) over the generic agent_shell
# fallback. Requires root for load and unload operations.
#
# Usage:
#   sudo deploy/apparmor/install-cordon-policies.sh
#   sudo deploy/apparmor/install-cordon-policies.sh --profile ai-agent
#   sudo deploy/apparmor/install-cordon-policies.sh --microvm
#   deploy/apparmor/install-cordon-policies.sh --dry-run
#   deploy/apparmor/install-cordon-policies.sh --check
#   sudo deploy/apparmor/install-cordon-policies.sh --unload
#
# Options:
#   --profile <slug>  Install only one built-in profile (repeatable).
#   --microvm         Also install cordon_<slug>_microvm variants.
#   --dry-run         Render and syntax-check without loading (no root needed).
#   --check           Verify every selected policy is loaded in enforce mode.
#   --unload          Remove the selected rendered policies.
#   -h, --help        Show this help.
#
# Environment:
#   CORDON_BIN        Cordon executable (default: cordon on PATH).
#   APPARMOR_PARSER   apparmor_parser executable (default: apparmor_parser).
#   AA_EXEC           aa-exec executable (default: aa-exec on PATH).
#
# Strictly complies with the PyCentric Zero Unicode Em-Dash Rule.
# =============================================================================
set -euo pipefail

PROFILES=(ai-agent untrusted-code package-build network-audit gui-desktop airgapped)
SELECTED=()
INCLUDE_MICROVM=0
DRY_RUN=0
CHECK=0
UNLOAD=0

usage() {
    cat <<'USAGE'
PyCentric Cordon AppArmor Policy Installer

Renders and loads the per-profile Cordon AppArmor policies so Cordon prefers
cordon_<slug> (and cordon_<slug>_microvm) over the generic agent_shell
fallback. Requires root for load and unload operations.

Usage:
  sudo deploy/apparmor/install-cordon-policies.sh
  sudo deploy/apparmor/install-cordon-policies.sh --profile ai-agent
  sudo deploy/apparmor/install-cordon-policies.sh --microvm
  deploy/apparmor/install-cordon-policies.sh --dry-run
  deploy/apparmor/install-cordon-policies.sh --check
  sudo deploy/apparmor/install-cordon-policies.sh --unload

Options:
  --profile <slug>  Install only one built-in profile (repeatable).
  --microvm         Also install cordon_<slug>_microvm variants.
  --dry-run         Render and syntax-check without loading (no root needed).
  --check           Verify every selected policy is loaded in enforce mode.
  --unload          Remove the selected rendered policies.
  -h, --help        Show this help.

Environment:
  CORDON_BIN        Cordon executable (default: cordon on PATH).
  APPARMOR_PARSER   apparmor_parser executable (default: apparmor_parser).
  AA_EXEC           aa-exec executable (default: aa-exec on PATH).
USAGE
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        --profile)
            shift
            if [[ $# -eq 0 || -z "$1" ]]; then
                echo "error: --profile requires a profile slug" >&2
                exit 2
            fi
            SELECTED+=("$1")
            ;;
        --microvm)
            INCLUDE_MICROVM=1
            ;;
        --dry-run)
            DRY_RUN=1
            ;;
        --check)
            CHECK=1
            ;;
        --unload)
            UNLOAD=1
            ;;
        -h|--help)
            usage
            exit 0
            ;;
        *)
            echo "error: unknown option '$1'" >&2
            usage >&2
            exit 2
            ;;
    esac
    shift
done

if [[ ${#SELECTED[@]} -eq 0 ]]; then
    SELECTED=("${PROFILES[@]}")
fi

for profile in "${SELECTED[@]}"; do
    case " ${PROFILES[*]} " in
        *" $profile "*) ;;
        *)
            echo "error: unknown profile '$profile'" >&2
            echo "valid profiles: ${PROFILES[*]}" >&2
            exit 2
            ;;
    esac
done

CORDON_BIN="${CORDON_BIN:-$(command -v cordon || true)}"
if [[ -z "$CORDON_BIN" ]]; then
    for candidate in /usr/local/bin/cordon /usr/bin/cordon "$HOME/.local/bin/cordon"; do
        if [[ -x "$candidate" ]]; then
            CORDON_BIN="$candidate"
            break
        fi
    done
fi
if [[ -z "$CORDON_BIN" || ! -x "$CORDON_BIN" ]]; then
    echo "error: cordon executable not found; set CORDON_BIN" >&2
    exit 1
fi

APPARMOR_PARSER="${APPARMOR_PARSER:-$(command -v apparmor_parser || true)}"
if [[ -z "$APPARMOR_PARSER" || ! -x "$APPARMOR_PARSER" ]]; then
    echo "error: apparmor_parser not found; install apparmor utilities" >&2
    exit 1
fi

AA_EXEC="${AA_EXEC:-$(command -v aa-exec || true)}"
if [[ -z "$AA_EXEC" || ! -x "$AA_EXEC" ]]; then
    echo "error: aa-exec not found; install apparmor utilities" >&2
    exit 1
fi

if [[ $EUID -ne 0 && $DRY_RUN -eq 0 && $CHECK -eq 0 ]]; then
    echo "error: loading or unloading policies requires root; use sudo or --dry-run" >&2
    exit 1
fi

if [[ $CHECK -eq 1 && $DRY_RUN -eq 1 ]]; then
    echo "error: --check and --dry-run are mutually exclusive" >&2
    exit 2
fi

if [[ $CHECK -eq 1 && $UNLOAD -eq 1 ]]; then
    echo "error: --check and --unload are mutually exclusive" >&2
    exit 2
fi

if [[ $DRY_RUN -eq 1 && $UNLOAD -eq 1 ]]; then
    echo "error: --dry-run and --unload are mutually exclusive" >&2
    exit 2
fi

TMP_DIR="$(mktemp -d)"
cleanup() {
    rm -rf "$TMP_DIR"
}
trap cleanup EXIT

render_policy() {
    local profile="$1"
    local microvm="$2"
    local suffix=""
    local name="cordon_${profile//-/_}"
    local args=(render-apparmor --profile "$profile")

    if [[ "$microvm" -eq 1 ]]; then
        suffix="_microvm"
        args+=(--microvm)
    fi
    name="${name}${suffix}"

    local file="$TMP_DIR/${name}.apparmor"
    "$CORDON_BIN" "${args[@]}" > "$file"
    printf '%s\n' "$file"
}

verify_loaded() {
    local name="$1"
    local label
    if ! label="$("$AA_EXEC" -p "$name" -- /bin/cat /proc/self/attr/current 2>/dev/null)"; then
        echo "FAILED $name is not loaded" >&2
        return 1
    fi
    if [[ "$label" != "$name (enforce)" ]]; then
        echo "FAILED $name is loaded but not enforcing (label: $label)" >&2
        return 1
    fi
    echo "OK $name (enforce)"
}

for profile in "${SELECTED[@]}"; do
    variants=(0)
    if [[ $INCLUDE_MICROVM -eq 1 ]]; then
        variants=(0 1)
    fi
    for microvm in "${variants[@]}"; do
        file="$(render_policy "$profile" "$microvm")"
        name="$(basename "$file" .apparmor)"

        if [[ $CHECK -eq 1 ]]; then
            verify_loaded "$name"
            continue
        fi

        if ! "$APPARMOR_PARSER" -Q -K "$file"; then
            echo "error: syntax validation failed for $name" >&2
            exit 1
        fi

        if [[ $DRY_RUN -eq 1 ]]; then
            echo "DRY-RUN $name syntax valid"
            continue
        fi

        if [[ $UNLOAD -eq 1 ]]; then
            "$APPARMOR_PARSER" -R "$file"
            echo "UNLOADED $name"
        else
            "$APPARMOR_PARSER" -r -W "$file"
            echo "LOADED $name"
        fi
    done
done
