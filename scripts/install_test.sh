#!/usr/bin/env bash

set -euo pipefail

readonly SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)"
readonly INSTALLER="${SCRIPT_DIR}/install.sh"

fail() {
    printf 'FAIL: %s\n' "$*" >&2
    exit 1
}

assert_contains() {
    [[ "$1" == *"$2"* ]] || fail "output did not contain: $2"
}

assert_no_publish_mutation() {
    [[ ! -e "${fixture}/sudo.calls" ]] || fail "sudo was invoked"
    [[ ! -e "${fixture}/go.calls" ]] || fail "go was invoked"
    [[ ! -e "${fake_home}/.local" ]] || fail "install directory was created"
}

assert_no_temporary_binary() {
    local temporary_files
    temporary_files="$(compgen -G "${fake_home}/.local/bin/.blind.*" || true)"
    [[ -z "$temporary_files" ]] || fail "temporary binary remains: $temporary_files"
}

make_executable() {
    local path="$1"
    shift
    printf '%s\n' '#!/bin/bash' "$@" > "$path"
    chmod +x "$path"
}

new_fixture() {
    fixture="$(mktemp -d)"
    fake_bin="${fixture}/bin"
    fake_home="${fixture}/home"
    mkdir -p "$fake_bin" "$fake_home"
    printf 'ID=fedora\n' > "${fixture}/os-release"
    for utility in chmod dirname mkdir mktemp mv rm; do
        ln -s "/usr/bin/${utility}" "${fake_bin}/${utility}"
    done
}

add_command() {
    make_executable "${fake_bin}/$1" 'exit 0'
}

add_successful_go() {
    make_executable "${fake_bin}/go" \
        'printf "%s\n" "$*" >> "$BLINDFOLD_TEST_GO_CALLS"' \
        '[[ "$1" == "build" && "$2" == "-o" && "$4" == "./cmd/blind" ]] || exit 91' \
        'printf "%s\n" "#!/bin/bash" "[[ \"\$1\" == version ]] || exit 92" "if [[ \"\$0\" == */.blind.* && -e \"\$HOME/.local/bin/blind\" ]]; then exit 93; fi" "printf '\''%s %s\\n'\'' \"\$0\" \"\$*\" >> \"\$BLINDFOLD_TEST_VERSION_CALLS\"" "printf '\''blind test-version\\n'\''" > "$3"'
}

run_installer() {
    local input="${1:-}"
    set +e
    output="$(printf '%s' "$input" | /usr/bin/env \
        HOME="$fake_home" \
        PATH="$fake_bin" \
        BLINDFOLD_OS_RELEASE_FILE="${fixture}/os-release" \
        BLINDFOLD_TEST_BIN="$fake_bin" \
        BLINDFOLD_TEST_SUDO_CALLS="${fixture}/sudo.calls" \
        BLINDFOLD_TEST_GO_CALLS="${fixture}/go.calls" \
        BLINDFOLD_TEST_VERSION_CALLS="${fixture}/version.calls" \
        /bin/bash "$INSTALLER" 2>&1)"
    status=$?
    set -e
}

test_non_fedora_is_rejected_before_mutation() {
    new_fixture
    printf 'ID=ubuntu\n' > "${fixture}/os-release"
    run_installer
    [[ $status -ne 0 ]] || fail "non-Fedora fixture unexpectedly succeeded"
    assert_contains "$output" "Fedora is required; found ubuntu"
    assert_no_publish_mutation
    rm -rf "$fixture"
}

test_all_missing_are_reported_before_mutation() {
    new_fixture
    run_installer
    [[ $status -ne 0 ]] || fail "missing prerequisites unexpectedly succeeded"
    assert_contains "$output" "Missing prerequisites: bwrap fd fzf codex go"
    assert_no_publish_mutation
    rm -rf "$fixture"
}

test_missing_go_is_rejected_before_mutation() {
    new_fixture
    for command_name in bwrap fd fzf codex; do add_command "$command_name"; done
    run_installer
    [[ $status -ne 0 ]] || fail "missing Go unexpectedly succeeded"
    assert_contains "$output" "Missing prerequisites: go"
    assert_contains "$output" "install Go"
    assert_no_publish_mutation
    rm -rf "$fixture"
}

test_missing_codex_is_never_installed_or_configured() {
    new_fixture
    for command_name in bwrap fd fzf; do add_command "$command_name"; done
    add_successful_go
    run_installer
    [[ $status -ne 0 ]] || fail "missing Codex unexpectedly succeeded"
    assert_contains "$output" "Missing prerequisites: codex"
    assert_contains "$output" "never installs or configures Codex"
    assert_no_publish_mutation
    rm -rf "$fixture"
}

test_partial_missing_list_and_cancellation_do_not_mutate() {
    new_fixture
    for command_name in bwrap fzf codex; do add_command "$command_name"; done
    add_successful_go
    add_command dnf
    make_executable "${fake_bin}/sudo" 'printf "%s\n" "$*" >> "$BLINDFOLD_TEST_SUDO_CALLS"'

    run_installer $'n\n'
    [[ $status -ne 0 ]] || fail "cancelled installation unexpectedly succeeded"
    assert_contains "$output" "Missing prerequisites: fd"
    assert_contains "$output" "Command: sudo dnf install fd-find"
    [[ "$output" != *"Command: sudo dnf install bubblewrap"* ]] || fail "displayed an extra package"
    assert_contains "$output" "installation cancelled; no changes were made"
    assert_no_publish_mutation
    rm -rf "$fixture"
}

test_approved_install_uses_one_exact_sudo_call_then_builds() {
    new_fixture
    for command_name in bwrap fzf codex; do add_command "$command_name"; done
    add_successful_go
    add_command dnf
    make_executable "${fake_bin}/sudo" \
        'printf "%s\n" "$*" >> "$BLINDFOLD_TEST_SUDO_CALLS"' \
        '[[ "$*" == "dnf install fd-find" ]] || exit 93' \
        'printf "%s\n" "#!/bin/bash" "exit 0" > "$BLINDFOLD_TEST_BIN/fd"' \
        'chmod +x "$BLINDFOLD_TEST_BIN/fd"'

    run_installer $'yes\n'
    [[ $status -eq 0 ]] || fail "approved install failed: $output"
    assert_contains "$output" "Command: sudo dnf install fd-find"
    [[ "$(<"${fixture}/sudo.calls")" == "dnf install fd-find" ]] || fail "sudo argv or call count was wrong"
    [[ "$(<"${fixture}/go.calls")" == "build -o "*" ./cmd/blind" ]] || fail "go build did not follow confirmation"
    assert_contains "$output" "blind test-version"
    [[ "${output#*blind test-version}" != *"blind test-version"* ]] || fail "candidate version output was not suppressed"
    assert_contains "$output" "Installed Blindfold at ${fake_home}/.local/bin/blind"
    assert_contains "$output" "Next: ${fake_home}/.local/bin/blind init"
    [[ -x "${fake_home}/.local/bin/blind" ]] || fail "binary was not installed"
    mapfile -t version_calls < "${fixture}/version.calls"
    [[ ${#version_calls[@]} -eq 2 ]] || fail "expected candidate and installed version checks"
    [[ "${version_calls[0]}" == "${fake_home}/.local/bin/.blind."*" version" ]] || fail "candidate was not verified first"
    [[ "${version_calls[1]}" == "${fake_home}/.local/bin/blind version" ]] || fail "installed path was not verified after publication"
    assert_no_temporary_binary
    rm -rf "$fixture"
}

test_build_failure_preserves_existing_binary_and_cleans_temp() {
    new_fixture
    for command_name in bwrap fd fzf codex; do add_command "$command_name"; done
    mkdir -p "${fake_home}/.local/bin"
    printf 'previous binary\n' > "${fake_home}/.local/bin/blind"
    make_executable "${fake_bin}/go" \
        'printf "%s\n" "$*" >> "$BLINDFOLD_TEST_GO_CALLS"' \
        'printf partial > "$3"' \
        'exit 94'

    run_installer
    [[ $status -ne 0 ]] || fail "failed build unexpectedly succeeded"
    [[ "$(<"${fake_home}/.local/bin/blind")" == "previous binary" ]] || fail "failed build replaced existing binary"
    assert_no_temporary_binary
    [[ ! -e "${fixture}/sudo.calls" ]] || fail "build failure invoked sudo"
    rm -rf "$fixture"
}

test_version_failure_preserves_existing_binary_and_cleans_temp() {
    new_fixture
    for command_name in bwrap fd fzf codex; do add_command "$command_name"; done
    mkdir -p "${fake_home}/.local/bin"
    printf 'previous binary\n' > "${fake_home}/.local/bin/blind"
    make_executable "${fake_bin}/go" \
        'printf "%s\n" "$*" >> "$BLINDFOLD_TEST_GO_CALLS"' \
        'printf "%s\n" "#!/bin/bash" "printf '\''version verification failed\\n'\'' >&2" "exit 95" > "$3"'

    run_installer
    [[ $status -ne 0 ]] || fail "failed version verification unexpectedly succeeded"
    assert_contains "$output" "version verification failed"
    assert_contains "$output" "built blind failed version verification"
    [[ "$(<"${fake_home}/.local/bin/blind")" == "previous binary" ]] || fail "failed verification replaced existing binary"
    assert_no_temporary_binary
    rm -rf "$fixture"
}

test_installed_version_failure_is_reported_after_publication() {
    new_fixture
    for command_name in bwrap fd fzf codex; do add_command "$command_name"; done
    make_executable "${fake_bin}/go" \
        'printf "%s\n" "$*" >> "$BLINDFOLD_TEST_GO_CALLS"' \
        'printf "%s\n" "#!/bin/bash" "if [[ \"\$0\" == */blind ]]; then printf '\''installed verification failed\\n'\'' >&2; exit 96; fi" "exit 0" > "$3"'

    run_installer
    [[ $status -ne 0 ]] || fail "installed verification failure unexpectedly succeeded"
    assert_contains "$output" "installed verification failed"
    assert_contains "$output" "installed blind failed version verification"
    [[ -x "${fake_home}/.local/bin/blind" ]] || fail "candidate was not atomically published before installed verification"
    assert_no_temporary_binary
    rm -rf "$fixture"
}

test_non_fedora_is_rejected_before_mutation
test_all_missing_are_reported_before_mutation
test_missing_go_is_rejected_before_mutation
test_missing_codex_is_never_installed_or_configured
test_partial_missing_list_and_cancellation_do_not_mutate
test_approved_install_uses_one_exact_sudo_call_then_builds
test_build_failure_preserves_existing_binary_and_cleans_temp
test_version_failure_preserves_existing_binary_and_cleans_temp
test_installed_version_failure_is_reported_after_publication
printf 'installer tests passed\n'
