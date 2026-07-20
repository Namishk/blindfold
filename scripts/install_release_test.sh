#!/usr/bin/env bash

set -euo pipefail

readonly SCRIPT_DIRECTORY="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)"
readonly INSTALLER="$SCRIPT_DIRECTORY/install-release.sh"
readonly TEST_ROOT="$(mktemp -d)"
readonly VERSION="9.8.7"

cleanup() {
    rm -rf -- "$TEST_ROOT"
}
trap cleanup EXIT

fail() {
    printf 'release installer test: %s\n' "$*" >&2
    exit 1
}

create_release() {
    local release_root="$TEST_ROOT/releases/download/v$VERSION"
    local archive_root="blindfold_${VERSION}_linux_amd64"

    mkdir -p -- "$release_root/$archive_root"
    printf '%s\n' '#!/usr/bin/env bash' "printf 'blind $VERSION (test, policy version 1)\\n'" > "$release_root/$archive_root/blind"
    chmod 0755 "$release_root/$archive_root/blind"
    tar -C "$release_root" -czf "$release_root/$archive_root.tar.gz" "$archive_root"
    (cd -- "$release_root" && sha256sum "./$archive_root.tar.gz" > checksums.txt)
    rm -rf -- "$release_root/$archive_root"
}

run_installer() {
    set +e
    output="$(HOME="$TEST_ROOT/home" BLINDFOLD_INSTALL_DIR="$TEST_ROOT/install" BLINDFOLD_RELEASE_BASE_URL="file://$TEST_ROOT/releases" "$INSTALLER" "v$VERSION" 2>&1)"
    status=$?
    set -e
}

create_release
run_installer
[[ $status -eq 0 ]] || fail "installation failed: $output"
[[ "$output" == *"Installed blind $VERSION"* ]] || fail "installed version was not reported: $output"
[[ "$($TEST_ROOT/install/blind version)" == "blind $VERSION (test, policy version 1)" ]] || fail "installed binary has the wrong version"

printf 'previous binary\n' > "$TEST_ROOT/install/blind"
release_root="$TEST_ROOT/releases/download/v$VERSION"
printf 'invalid checksum\n' > "$release_root/checksums.txt"
run_installer
[[ $status -ne 0 ]] || fail "invalid checksum unexpectedly succeeded"
[[ "$(<"$TEST_ROOT/install/blind")" == "previous binary" ]] || fail "failed installation replaced the existing binary"

"$INSTALLER" --help >/dev/null
printf 'release installer tests passed\n'
