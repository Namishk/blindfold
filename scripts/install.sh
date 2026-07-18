#!/usr/bin/env bash

set -euo pipefail

fail() {
    printf 'blind installer: %s\n' "$*" >&2
    exit 1
}

missing_commands=()
missing_packages=()

record_missing_command() {
    local command_name="$1"
    local package_name="${2:-}"

    if ! command -v "$command_name" >/dev/null 2>&1; then
        missing_commands+=("$command_name")
        if [[ -n "$package_name" ]]; then
            missing_packages+=("$package_name")
        fi
    fi
}

record_missing_command bwrap bubblewrap
if ! command -v fd >/dev/null 2>&1 && ! command -v fdfind >/dev/null 2>&1; then
    missing_commands+=("fd/fdfind")
    missing_packages+=("fd")
fi
record_missing_command fzf fzf
record_missing_command go
if ! command -v codex >/dev/null 2>&1 && ! command -v claude >/dev/null 2>&1 && ! command -v opencode >/dev/null 2>&1; then
    missing_commands+=("agent(codex/claude/opencode)")
fi

if ((${#missing_commands[@]} > 0)); then
    printf 'Missing prerequisites: %s\n' "${missing_commands[*]}" >&2
fi

if ! command -v go >/dev/null 2>&1; then
    fail "install Go, then run this installer again"
fi

if ! command -v codex >/dev/null 2>&1 && ! command -v claude >/dev/null 2>&1 && ! command -v opencode >/dev/null 2>&1; then
    fail "install and configure Codex, Claude Code, or OpenCode yourself, then run this installer again; Blindfold never installs or configures agents"
fi

if ((${#missing_packages[@]} > 0)); then
    package_manager=""
    install_args=()
    resolved_packages=()
    if command -v apt-get >/dev/null 2>&1; then
        package_manager="apt-get"
        install_args=(install)
    elif command -v dnf >/dev/null 2>&1; then
        package_manager="dnf"
        install_args=(install)
    elif command -v pacman >/dev/null 2>&1; then
        package_manager="pacman"
        install_args=(-S --needed)
    elif command -v zypper >/dev/null 2>&1; then
        package_manager="zypper"
        install_args=(install)
    else
        fail "install these packages with your distribution's package manager: ${missing_packages[*]}"
    fi

    for package_name in "${missing_packages[@]}"; do
        if [[ "$package_name" == "fd" && ( "$package_manager" == "apt-get" || "$package_manager" == "dnf" ) ]]; then
            resolved_packages+=(fd-find)
        else
            resolved_packages+=("$package_name")
        fi
    done

    command -v sudo >/dev/null 2>&1 || fail "sudo is required to install packages: ${resolved_packages[*]}"

    printf 'Blindfold needs Linux packages: %s\n' "${resolved_packages[*]}"
    printf 'Command: sudo %s' "$package_manager"
    printf ' %s' "${install_args[@]}" "${resolved_packages[@]}"
    printf '\n'
    printf 'Run this command with sudo? [y/N] '
    read -r answer || answer=""
    case "$answer" in
        y|Y|yes|YES|Yes) ;;
        *) fail "installation cancelled; no changes were made" ;;
    esac

    sudo "$package_manager" "${install_args[@]}" "${resolved_packages[@]}"

    remaining_packages=()
    command -v bwrap >/dev/null 2>&1 || remaining_packages+=(bubblewrap)
    if ! command -v fd >/dev/null 2>&1 && ! command -v fdfind >/dev/null 2>&1; then
        remaining_packages+=(fd)
    fi
    command -v fzf >/dev/null 2>&1 || remaining_packages+=(fzf)
    ((${#remaining_packages[@]} == 0)) || fail "$package_manager completed but commands are still missing for: ${remaining_packages[*]}"
fi

readonly REPOSITORY_ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)"
readonly INSTALL_DIRECTORY="${HOME}/.local/bin"
readonly INSTALL_PATH="${INSTALL_DIRECTORY}/blind"

mkdir -p -- "$INSTALL_DIRECTORY"
temporary_binary="$(mktemp "${INSTALL_DIRECTORY}/.blind.XXXXXXXX")"
cleanup() {
    local exit_status="$?"

    if [[ -e "$temporary_binary" ]] && ! rm -f -- "$temporary_binary"; then
        printf 'blind installer: failed to remove temporary binary at %s\n' "$temporary_binary" >&2
        return 1
    fi
    return "$exit_status"
}
trap cleanup EXIT

(cd -- "$REPOSITORY_ROOT" && go build -o "$temporary_binary" ./cmd/blind)
chmod 0755 "$temporary_binary"
if ! "$temporary_binary" version >/dev/null; then
    fail "built blind failed version verification"
fi

backup_path=""
if [[ -e "$INSTALL_PATH" || -L "$INSTALL_PATH" ]]; then
    backup_path="$(mktemp "${INSTALL_DIRECTORY}/.blind.backup.XXXXXXXX")"
    if ! rm -f -- "$backup_path"; then
        fail "failed to prepare backup path at $backup_path"
    fi
    if ! mv -- "$INSTALL_PATH" "$backup_path"; then
        fail "failed to preserve existing blind at $backup_path"
    fi
fi

if ! mv -- "$temporary_binary" "$INSTALL_PATH"; then
    if [[ -n "$backup_path" ]] && ! mv -- "$backup_path" "$INSTALL_PATH"; then
        fail "failed to publish blind and failed to restore existing blind from $backup_path"
    fi
    fail "failed to publish blind at $INSTALL_PATH"
fi

if ! "$INSTALL_PATH" version; then
    if ! rm -f -- "$INSTALL_PATH"; then
        fail "installed blind failed version verification and could not be removed from $INSTALL_PATH"
    fi
    if [[ -n "$backup_path" ]] && ! mv -- "$backup_path" "$INSTALL_PATH"; then
        fail "installed blind failed version verification and existing blind could not be restored from $backup_path"
    fi
    fail "installed blind failed version verification"
fi
if [[ -n "$backup_path" ]] && ! rm -f -- "$backup_path"; then
    fail "installed blind succeeded but backup could not be removed from $backup_path"
fi
trap - EXIT
printf 'Installed Blindfold at %s\n' "$INSTALL_PATH"
printf 'Next: %s init\n' "$INSTALL_PATH"
