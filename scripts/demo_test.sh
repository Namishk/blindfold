#!/usr/bin/env bash

set -euo pipefail

readonly SCRIPT_DIRECTORY="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)"
readonly DEMO_SCRIPT="$SCRIPT_DIRECTORY/demo.sh"
readonly TEST_ROOT="$(mktemp -d)"
readonly BASH_COMMAND="$(command -v bash)"

cleanup_test_root() {
    rm -rf -- "$TEST_ROOT"
}
trap cleanup_test_root EXIT

fail() {
    printf 'demo test: %s\n' "$*" >&2
    exit 1
}

expect_failure() {
    if "$@" >/dev/null 2>&1; then
        fail "command unexpectedly succeeded: $*"
    fi
}

normal="$TEST_ROOT/normal"
"$DEMO_SCRIPT" --setup "$normal" >/dev/null
[[ -f "$normal/.env" && -d "$normal/.git" && -f "$normal/reference/guide.txt" && -f "$normal/workspace/input.txt" ]] || fail "setup did not create the demo"
grep -q 'network = "isolated"' "$normal/.blindfold.toml" || fail "setup did not isolate networking"
grep -q 'access = "read-only"' "$normal/.blindfold.toml" || fail "setup omitted read-only content"
grep -q 'access = "read-write"' "$normal/.blindfold.toml" || fail "setup omitted read-write content"
"$DEMO_SCRIPT" --cleanup "$normal" >/dev/null
[[ ! -e "$normal" ]] || fail "cleanup left the demo directory"

existing="$TEST_ROOT/existing"
mkdir -- "$existing"
printf 'preserve me\n' > "$existing/original"
expect_failure "$DEMO_SCRIPT" --setup "$existing"
[[ "$(<"$existing/original")" == "preserve me" ]] || fail "setup changed a pre-existing target"

missing_git_bin="$TEST_ROOT/missing-git-bin"
mkdir -- "$missing_git_bin"
ln -s -- "$(command -v dirname)" "$missing_git_bin/dirname"
ln -s -- "$(command -v basename)" "$missing_git_bin/basename"
missing_git_target="$TEST_ROOT/missing-git"
expect_failure env PATH="$missing_git_bin" "$BASH_COMMAND" "$DEMO_SCRIPT" --setup "$missing_git_target"
[[ ! -e "$missing_git_target" ]] || fail "missing Git left a demo directory"

failing_git_bin="$TEST_ROOT/failing-git-bin"
mkdir -- "$failing_git_bin"
printf '#!/usr/bin/env bash\nexit 23\n' > "$failing_git_bin/git"
chmod 0755 "$failing_git_bin/git"
failing_git_target="$TEST_ROOT/failing-git"
expect_failure env PATH="$failing_git_bin:$PATH" "$DEMO_SCRIPT" --setup "$failing_git_target"
[[ ! -e "$failing_git_target" ]] || fail "failing Git left a demo directory"

missing_marker="$TEST_ROOT/missing-marker"
mkdir -- "$missing_marker"
printf 'preserve me\n' > "$missing_marker/original"
expect_failure "$DEMO_SCRIPT" --cleanup "$missing_marker"
[[ -f "$missing_marker/original" ]] || fail "cleanup removed a directory without a marker"

mismatched_marker="$TEST_ROOT/mismatched-marker"
mkdir -- "$mismatched_marker"
printf 'different marker\n' > "$mismatched_marker/.blindfold-demo-marker"
printf 'preserve me\n' > "$mismatched_marker/original"
expect_failure "$DEMO_SCRIPT" --cleanup "$mismatched_marker"
[[ -f "$mismatched_marker/original" ]] || fail "cleanup removed a directory with a mismatched marker"

missing_parent="$TEST_ROOT/does-not-exist/demo"
"$DEMO_SCRIPT" --help "$missing_parent" >/dev/null
"$DEMO_SCRIPT" --help >/dev/null

if [[ "${BLINDFOLD_RUN_DEMO_INTEGRATION:-}" == "1" ]]; then
    integration="$TEST_ROOT/integration"
    "$DEMO_SCRIPT" "$integration" > "$TEST_ROOT/integration-output"
    grep -q 'All Blindfold demo checks passed.' "$TEST_ROOT/integration-output" || fail "verified demo did not report success"
    [[ ! -e "$integration" ]] || fail "verified demo left its project behind"
fi

printf 'demo tests passed\n'
