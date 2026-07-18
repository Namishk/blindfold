#!/usr/bin/env bash

set -euo pipefail

readonly MARKER_TEXT="blindfold disposable demo with fake fixtures"
readonly DEFAULT_DEMO_DIRECTORY="${PWD}/blindfold-demo"

fail() {
    printf 'blind demo: %s\n' "$*" >&2
    exit 1
}

usage() {
    printf 'Usage: %s --setup [directory]\n' "$0"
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
        mkdir -- "$demo_directory/secrets"
        printf '%s\n' 'BLINDFOLD_DEMO_TOKEN=NOT_A_REAL_TOKEN' > "$demo_directory/.env"
        printf '%s\n' '{"customer":"FAKE-CUSTOMER-000","record":"NOT-REAL-DATA"}' > "$demo_directory/secrets/customer.json"
        printf '%s\n' 'unedited host-visible demo file' > "$demo_directory/public.txt"
        printf '%s\n' \
            'version = 1' \
            '' \
            '[[paths]]' \
            'path = ".env"' \
            'access = "deny"' \
            'reason = "visibly fake Build Week fixture"' \
            '' \
            '[[paths]]' \
            'path = "secrets"' \
            'access = "deny"' \
            'reason = "visibly fake Build Week fixture directory"' \
            > "$demo_directory/.blindfold.toml"
        git -C "$demo_directory" init --quiet
    )

    printf 'Created disposable demo at %s\n' "$demo_directory"
    printf 'All protected values are conspicuously fake. Next: cd %q\n' "$demo_directory"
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

if (($# >= 1)) && [[ "$1" == "-h" || "$1" == "--help" ]]; then
    usage
    exit 0
fi

if (($# < 1 || $# > 2)); then
    usage >&2
    exit 2
fi

action="$1"
demo_directory="$(resolve_target "${2:-$DEFAULT_DEMO_DIRECTORY}")"
case "$action" in
    --setup) setup "$demo_directory" ;;
    --cleanup) cleanup "$demo_directory" ;;
    *) usage >&2; exit 2 ;;
esac
