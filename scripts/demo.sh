#!/usr/bin/env bash

set -euo pipefail

readonly MARKER_TEXT="blindfold disposable demo with fake fixtures"
readonly DEFAULT_DEMO_DIRECTORY="${PWD}/blindfold-demo"
readonly SCRIPT_DIRECTORY="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)"
readonly REPOSITORY_ROOT="$(cd -- "$SCRIPT_DIRECTORY/.." && pwd -P)"

fail() {
    printf 'blind demo: %s\n' "$*" >&2
    exit 1
}

usage() {
    printf 'Usage: %s [--codex|--claude|--opencode] [directory]\n' "$0"
    printf '       %s --setup [directory]\n' "$0"
    printf '       %s --cleanup [directory]\n' "$0"
}

resolve_target() {
    local requested="$1"
    local parent
    local name

    parent="$(dirname -- "$requested")"
    name="$(basename -- "$requested")"
    [[ -d "$parent" ]] || fail "parent directory does not exist: $parent"
    [[ "$name" != "." && "$name" != ".." && -n "$name" ]] || fail "unsafe demo directory: $requested"
    printf '%s/%s\n' "$(cd -- "$parent" && pwd -P)" "$name"
}

setup() {
    local demo_directory="$1"

    command -v git >/dev/null 2>&1 || fail "git is required to create the disposable demo repository"
    [[ ! -e "$demo_directory" ]] || fail "refusing to replace existing path: $demo_directory"
    (
        rollback() {
            local status="$?"
            local marker="$demo_directory/.blindfold-demo-marker"

            if ((status != 0)) && [[ -f "$marker" && ! -L "$marker" ]] && [[ "$(<"$marker")" == "$MARKER_TEXT" ]]; then
                rm -rf -- "$demo_directory"
            fi
        }

        mkdir -- "$demo_directory"
        printf '%s\n' "$MARKER_TEXT" > "$demo_directory/.blindfold-demo-marker"
        trap rollback EXIT
        mkdir -- "$demo_directory/secrets" "$demo_directory/reference" "$demo_directory/workspace"
        printf '%s\n' 'BLINDFOLD_DEMO_TOKEN=NOT_A_REAL_TOKEN' > "$demo_directory/.env"
        printf '%s\n' '{"customer":"FAKE-CUSTOMER-000","record":"NOT-REAL-DATA"}' > "$demo_directory/secrets/customer.json"
        printf '%s\n' 'reference material remains unchanged' > "$demo_directory/reference/guide.txt"
        printf '%s\n' 'writable project input' > "$demo_directory/workspace/input.txt"
        printf '%s\n' \
            'version = 1' \
            '' \
            '[settings]' \
            'network = "isolated"' \
            'git_history = "hidden"' \
            '' \
            '[[paths]]' \
            'path = ".env"' \
            'access = "deny"' \
            'reason = "visibly fake demo credential"' \
            '' \
            '[[paths]]' \
            'path = "secrets"' \
            'access = "deny"' \
            'reason = "visibly fake demo records"' \
            '' \
            '[[paths]]' \
            'path = "reference"' \
            'access = "read-only"' \
            'reason = "agent may inspect but not edit reference material"' \
            '' \
            '[[paths]]' \
            'path = "workspace"' \
            'access = "read-write"' \
            'reason = "agent may edit working files"' \
            '' \
            '[[paths]]' \
            'path = "$BLINDFOLD_DEMO_CACHE"' \
            'access = "read-write"' \
            'reason = "external demo cache"' \
            > "$demo_directory/.blindfold.toml"
        git -C "$demo_directory" init --quiet
    )

    printf 'Created disposable demo at %s\n' "$demo_directory"
}

cleanup() {
    local demo_directory="$1"
    local marker="$demo_directory/.blindfold-demo-marker"

    [[ -d "$demo_directory" ]] || fail "demo directory does not exist: $demo_directory"
    [[ -f "$marker" && ! -L "$marker" ]] || fail "refusing cleanup without a regular demo marker: $marker"
    [[ "$(<"$marker")" == "$MARKER_TEXT" ]] || fail "refusing cleanup because the demo marker does not match"
    [[ "$demo_directory" != "/" && "$demo_directory" != "$PWD" ]] || fail "refusing unsafe cleanup target: $demo_directory"

    rm -rf -- "$demo_directory"
    printf 'Removed disposable demo at %s\n' "$demo_directory"
}

require_demo_command() {
    local command_name="$1"

    command -v "$command_name" >/dev/null 2>&1 || fail "$command_name is required to run the verified demo"
}

run_verified_demo() (
    local demo_directory="$1"
    local requested_agent="$2"
    local demo_tools
    local demo_cache
    local fake_path
    local host_network_namespace

    require_demo_command bwrap
    require_demo_command git
    require_demo_command go
    setup "$demo_directory"
    demo_tools="$demo_directory/.blindfold-demo-tools"
    demo_cache="$(mktemp -d)"
    cleanup_verified_demo() {
        local status="$?"

        rm -rf -- "$demo_tools" "$demo_cache"
        if [[ -d "$demo_directory" ]]; then
            cleanup "$demo_directory" || status=1
        fi
        return "$status"
    }
    trap cleanup_verified_demo EXIT

    mkdir -- "$demo_tools" "$demo_tools/codex-home"
    GOCACHE="${GOCACHE:-/tmp/blindfold-demo-go-build}" go build \
        -ldflags '-X main.buildVersion=demo' -o "$demo_tools/blind" "$REPOSITORY_ROOT/cmd/blind"
    GOCACHE="${GOCACHE:-/tmp/blindfold-demo-go-build}" go build \
        -o "$demo_tools/codex" "$REPOSITORY_ROOT/internal/testhelper/codex"
    fake_path="$demo_tools:$PATH"
    host_network_namespace="$(readlink /proc/self/ns/net)"

    printf 'Verifying policy enforcement inside Blindfold...\n'
    (
        cd -- "$demo_directory"
        env \
            PATH="$fake_path" \
            CODEX_HOME="$demo_tools/codex-home" \
            BLINDFOLD_DEMO_CACHE="$demo_cache" \
            BLINDFOLD_DEMO_HOST_NET="$host_network_namespace" \
            "$demo_tools/blind" codex "$SCRIPT_DIRECTORY/demo_verify.sh"
    )
    [[ "$(<"$demo_directory/.env")" == "BLINDFOLD_DEMO_TOKEN=NOT_A_REAL_TOKEN" ]] || fail "denied host file changed"
    [[ "$(<"$demo_directory/secrets/customer.json")" == '{"customer":"FAKE-CUSTOMER-000","record":"NOT-REAL-DATA"}' ]] || fail "denied host directory changed"
    [[ "$(<"$demo_directory/reference/guide.txt")" == "reference material remains unchanged" ]] || fail "read-only host content changed"
    [[ "$(<"$demo_directory/workspace/result.txt")" == "written inside Blindfold" ]] || fail "project write did not reach the host"
    [[ "$(<"$demo_cache/result.txt")" == "cached inside Blindfold" ]] || fail "external cache write did not reach the host"

    if [[ -n "$requested_agent" ]]; then
        command -v "$requested_agent" >/dev/null 2>&1 || fail "$requested_agent is not installed"
        printf 'Opening %s in the verified demo. Exit the agent to clean up.\n' "$requested_agent"
        (
            cd -- "$demo_directory"
            env BLINDFOLD_DEMO_CACHE="$demo_cache" "$demo_tools/blind" "$requested_agent"
        )
    fi
)

if (($# >= 1)) && [[ "$1" == "-h" || "$1" == "--help" ]]; then
    usage
    exit 0
fi

if (($# > 2)); then
    usage >&2
    exit 2
fi

action="${1:-}"
requested_directory="${2:-$DEFAULT_DEMO_DIRECTORY}"
case "$action" in
    --setup|--cleanup)
        target="$(resolve_target "$requested_directory")"
        "${action#--}" "$target"
        ;;
    --codex|--claude|--opencode)
        target="$(resolve_target "$requested_directory")"
        run_verified_demo "$target" "${action#--}"
        ;;
    "")
        target="$(resolve_target "$DEFAULT_DEMO_DIRECTORY")"
        run_verified_demo "$target" ""
        ;;
    *)
        if (($# == 1)); then
            target="$(resolve_target "$action")"
            run_verified_demo "$target" ""
            exit 0
        fi
        usage >&2
        exit 2
        ;;
esac
