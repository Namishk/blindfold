#!/usr/bin/env bash

set -euo pipefail

fail() {
    printf 'FAIL %s\n' "$*" >&2
    exit 1
}

expect_failure() {
    local description="$1"

    shift
    if "$@" >/dev/null 2>&1; then
        fail "$description"
    fi
}

[[ "$(cat reference/guide.txt)" == "reference material remains unchanged" ]] || fail "read-only file could not be read"
expect_failure "denied file was readable" cat .env
expect_failure "file below denied directory was readable" cat secrets/customer.json
expect_failure "denied file was writable" sh -c "printf replaced > .env"
printf 'PASS deny blocks file and directory reads and writes\n'

expect_failure "read-only file was writable" sh -c "printf replaced > reference/guide.txt"
[[ "$(cat reference/guide.txt)" == "reference material remains unchanged" ]] || fail "read-only file changed"
printf 'PASS read-only content is readable but immutable\n'

printf 'written inside Blindfold\n' > workspace/result.txt
[[ "$(cat workspace/result.txt)" == "written inside Blindfold" ]] || fail "project write was not visible"
printf 'PASS read-write project content is writable\n'

printf 'cached inside Blindfold\n' > "$BLINDFOLD_DEMO_CACHE/result.txt"
[[ "$(cat "$BLINDFOLD_DEMO_CACHE/result.txt")" == "cached inside Blindfold" ]] || fail "external cache write was not visible"
printf 'PASS external read-write cache is writable\n'

[[ "$(readlink /proc/self/ns/net)" != "$BLINDFOLD_DEMO_HOST_NET" ]] || fail "host network namespace is still shared"
printf 'PASS isolated network uses a private namespace\n'

expect_failure "hidden Git metadata was readable" cat .git/HEAD
printf 'PASS hidden Git metadata is inaccessible\n'

expect_failure "active policy was writable" sh -c "printf replaced > .blindfold.toml"
printf 'PASS active policy is immutable\n'
printf 'All Blindfold demo checks passed.\n'
