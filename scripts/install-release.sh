#!/usr/bin/env bash

set -euo pipefail

readonly RELEASE_BASE_URL="${BLINDFOLD_RELEASE_BASE_URL:-https://github.com/Namishk/blindfold/releases}"
readonly INSTALL_DIRECTORY="${BLINDFOLD_INSTALL_DIR:-${HOME}/.local/bin}"

fail() {
    printf 'blind release installer: %s\n' "$*" >&2
    exit 1
}

usage() {
    printf 'Usage: %s [version]\n' "$0"
    printf 'Install the latest release, or a version such as v0.1.0.\n'
}

if (($# > 1)); then
    usage >&2
    exit 2
fi
if (($# == 1)) && [[ "$1" == "-h" || "$1" == "--help" ]]; then
    usage
    exit 0
fi

for command_name in curl tar sha256sum install mktemp; do
    command -v "$command_name" >/dev/null 2>&1 || fail "$command_name is required"
done

tag="${1:-}"
if [[ -z "$tag" ]]; then
    latest_url="$(curl -fsSL -o /dev/null -w '%{url_effective}' "$RELEASE_BASE_URL/latest")" || fail "find latest release"
    tag="${latest_url##*/}"
fi
[[ "$tag" == v* ]] || tag="v$tag"
[[ "$tag" =~ ^v[0-9]+\.[0-9]+\.[0-9]+([.-][0-9A-Za-z.-]+)?$ ]] || fail "invalid release version: $tag"
version="${tag#v}"

case "$(uname -m)" in
    x86_64|amd64) architecture="amd64" ;;
    aarch64|arm64) architecture="arm64" ;;
    *) fail "unsupported Linux architecture: $(uname -m)" ;;
esac
[[ "$(uname -s)" == "Linux" ]] || fail "Blindfold releases support Linux only"

archive="blindfold_${version}_linux_${architecture}.tar.gz"
archive_root="${archive%.tar.gz}"
temporary_directory="$(mktemp -d)"
temporary_install=""
cleanup() {
    local status="$?"

    rm -rf -- "$temporary_directory"
    if [[ -n "$temporary_install" ]]; then
        rm -f -- "$temporary_install"
    fi
    return "$status"
}
trap cleanup EXIT

download_base="$RELEASE_BASE_URL/download/$tag"
curl -fsSL -o "$temporary_directory/$archive" "$download_base/$archive" || fail "download $archive"
curl -fsSL -o "$temporary_directory/checksums.txt" "$download_base/checksums.txt" || fail "download checksums.txt"
(
    cd -- "$temporary_directory"
    checksum_line="$(awk -v name="./$archive" '$2 == name { print; found = 1 } END { if (!found) exit 1 }' checksums.txt)" || fail "checksum for $archive is missing"
    printf '%s\n' "$checksum_line" | sha256sum -c - >/dev/null
) || fail "checksum verification failed for $archive"

tar -xzf "$temporary_directory/$archive" -C "$temporary_directory"
candidate="$temporary_directory/$archive_root/blind"
[[ -f "$candidate" && ! -L "$candidate" ]] || fail "archive does not contain a regular blind binary"
chmod 0755 "$candidate"
version_output="$("$candidate" version)" || fail "downloaded blind failed version verification"
[[ "$version_output" == "blind $version "* ]] || fail "downloaded binary reports an unexpected version: $version_output"

mkdir -p -- "$INSTALL_DIRECTORY"
[[ ! -d "$INSTALL_DIRECTORY/blind" ]] || fail "install target is a directory: $INSTALL_DIRECTORY/blind"
temporary_install="$(mktemp "$INSTALL_DIRECTORY/.blind.XXXXXXXX")"
install -m 0755 "$candidate" "$temporary_install"
mv -f -- "$temporary_install" "$INSTALL_DIRECTORY/blind"
temporary_install=""
installed_version="$($INSTALL_DIRECTORY/blind version)" || fail "installed blind failed version verification"
[[ "$installed_version" == "blind $version "* ]] || fail "installed binary reports an unexpected version: $installed_version"

printf 'Installed %s at %s\n' "$installed_version" "$INSTALL_DIRECTORY/blind"
