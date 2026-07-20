# Blindfold

Blindfold launches coding agents inside a Bubblewrap mount namespace on Linux.
The project remains live and writable, while exact paths selected by the user
are replaced inside the sandbox with inaccessible mount points. The same view
is inherited by shells, interpreters, test runners, local subagents, and
other child processes.

## Threat model summary

Blindfold treats the launched coding agent and every process it starts as
untrusted. The host user, the `blind` binary, the policy loaded at startup,
Bubblewrap, and the Linux kernel remain trusted. Its security boundary is the
mount and network namespace assembled before the agent starts: configured
denied paths are replaced with inaccessible mounts, the host is read-only by
default, explicit writable paths are overmounted read-write, and isolated mode
uses a private network namespace.

Blindfold is designed to contain accidental or agent-initiated filesystem
access through ordinary child processes. It is not a defense against kernel or
Bubblewrap vulnerabilities, root, secrets already copied elsewhere, remote
services that can access the host, or paths outside the policy's exact startup
snapshot. Review `blind explain` before launch. The precise guarantee and the
complete limitations follow.

## Filesystem guarantee

While an agent launched by Blindfold is running, a process inside that sandbox cannot read or
modify the host object reachable through a configured `deny` path. For a file,
its name and metadata may remain visible, but opening it for data access,
reading, writing, truncating, renaming, or replacing it must fail. A denied
directory also denies traversal and all current and future descendants.

This is a filesystem guarantee for the configured path, not a claim that the
filename disappears or that information already copied elsewhere is retracted.
Blindfold fails closed: an invalid policy, unresolved required path, missing
prerequisite, or Bubblewrap setup failure stops startup instead of launching an
unsandboxed or partially protected agent.

## Install on Linux

Download the archive for your architecture from the GitHub release, verify it
against `checksums.txt`, and install the binary:

```sh
tar -xzf blindfold_VERSION_linux_amd64.tar.gz
install -Dm755 blindfold_VERSION_linux_amd64/blind "$HOME/.local/bin/blind"
blind version
```

From a source checkout, the release installer performs the download, checksum,
architecture selection, atomic installation, and installed-version check:

```sh
./scripts/install-release.sh          # latest release
./scripts/install-release.sh v0.1.0   # specific release
```

It installs to `~/.local/bin/blind` by default. Set
`BLINDFOLD_INSTALL_DIR` to choose another directory. `blind version` reports
the version embedded in that installed binary; official release archives embed
their tag version.

Release archives are built for Linux `amd64` and `arm64`. You may alternatively
build from source as described below.

Blindfold requires Go, at least one supported agent already installed and
configured by you, and the commands `bwrap`, `fd` or `fdfind`, and `fzf`.
Bubblewrap 0.11.0 or newer is
required. From this repository:

```sh
./scripts/install.sh
export PATH="$HOME/.local/bin:$PATH"
blind version
```

The installer detects prerequisites before changing the system. When packages
are missing, it supports `apt-get` (Debian and Ubuntu), `dnf` (Fedora-family),
`pacman` (Arch-family), and `zypper` (openSUSE). It displays the exact `sudo`
command and asks before running it. Other Linux distributions work when the
required commands are already installed; otherwise the installer reports the
packages for you to install manually.

The installer never installs or configures coding agents. It builds Blindfold,
installs it as `~/.local/bin/blind`, and verifies `blind version`. Distribution package
versions vary: for example, older stable releases may ship Bubblewrap older than
0.11.0 and therefore require a newer trusted package source or a distribution
upgrade.

## Set up a project

Run the selector at a project root (or pass a path):

```sh
cd /path/to/project
blind init
# equivalent from elsewhere: blind init /path/to/project
```

`blind init` writes policy settings and exact paths to `.blindfold.toml` through five
interactive steps:

1. If `.env` exists, choose whether to protect it.
2. If `.gitignore` exists, choose **Yes** to protect every currently matched
   path, **Custom** to select from the complete matched file and directory list,
   or **Manual** to import nothing from `.gitignore`.
3. Browse the project tree. Use Space to select a file or directory; the row
   shows its access level. `[x]` marks a selected path, while `[~]` on a
   directory means it contains selected descendants. Left/Right cycles a
   selected row through `deny`, `read-only`, and `read-write`. On an unselected
   directory, Right enters and Left returns to its parent; Backspace always
   returns to the parent. The browser preserves selections and each directory's
   cursor position while navigating. Enter submits all selections.
4. Choose whether the agent may share the host network or receives an isolated
   network namespace.
5. In a Git repository, choose whether Git history remains visible.

Git ignore rules remain hints rather than an automatic security policy: only
the option chosen in step 2 is written. `.git` is managed by step 5 rather than
the file tree. The
initializer refuses to overwrite an existing policy and never previews file
contents.

Inspect before launching:

```sh
blind explain
blind explain claude
blind dry-run
blind dry-run codex exec "run the focused tests"
blind dry-run opencode run "run the focused tests"
blind codex
blind codex "inspect the current change"
blind codex exec "run the focused tests"
blind claude "inspect the current change"
blind opencode run "inspect the current change"
```

Supported agent commands are `codex`, `claude`, and `opencode`. Codex remains
the default for `blind explain` and `blind dry-run` when no agent name is given.
Each adapter preserves user arguments, validates agent-specific directory
options against the project boundary, and adds only the permission-bypass flag
required by that agent. OpenCode needs no injected bypass flag because its tools
are enabled by default.

The selected agent's state directory is writable so authentication, sessions,
and settings continue to work: `CODEX_HOME` or `~/.codex` for Codex,
`CLAUDE_CONFIG_DIR` or `~/.claude` for Claude Code, and
`$XDG_DATA_HOME/opencode` or `~/.local/share/opencode` for OpenCode. The rest of
the host remains in the base read-only view unless the policy grants write
access.

`blind explain [agent]` reports resolved rules, implicit host-control restrictions,
effective mounts, Git behavior, retained networking, and applicable
limitations. `blind dry-run` compiles the same plan without mounting or
starting the agent; its mount entries show that denial comes from inaccessible
mounts, not a blacklist of commands. Agent arguments are forwarded as an
argument vector, not interpolated by a shell.

The default host filesystem view is read-only. The project and explicit
`read-write` paths are overmounted writable, deny mounts are applied last, and
the active `.blindfold.toml` is readable but not writable in the sandbox.

## Policy configuration reference

Blindfold reads the nearest `.blindfold.toml` found in the current directory or
one of its parents. The file must be a regular file. Unknown fields, missing
required fields, unsupported values, and invalid combinations stop launch; they
are never silently ignored.

A complete example using every configurable field is:

```toml
version = 1

[settings]
network = "isolated"
git_history = "hidden"

[[paths]]
path = ".env"
access = "deny"
optional = true
reason = "local application credentials"

[[paths]]
path = "docs/reference"
access = "read-only"
reason = "agent may inspect but not modify reference material"

[[paths]]
path = "$SHARED_BUILD_CACHE"
access = "read-write"
optional = false
reason = "external build cache"
```

### Top-level fields

| Field | Required | Allowed values | Meaning |
| --- | --- | --- | --- |
| `version` | Yes | `1` | Policy format version. Any other version is rejected. |
| `settings` | No | `[settings]` table | Basic sandbox and repository behavior. Each omitted setting uses its compatibility default. |
| `paths` | No | Repeated `[[paths]]` tables | Exact file or directory rules. An empty list is valid; Blindfold still applies its implicit host-control denies and protects the active policy. |

### `[settings]` fields

| Field | Required | Default | Meaning |
| --- | --- | --- | --- |
| `network` | No | `"shared"` | `"shared"` retains the host network namespace. `"isolated"` creates a private network namespace and does not add network interfaces. |
| `git_history` | No | `"visible"` | `"visible"` keeps ordinary Git behavior. `"hidden"` denies `.git` and discovered external worktree or submodule metadata, disabling repository-history operations inside Blindfold. |

### `[[paths]]` fields

| Field | Required | Default | Meaning |
| --- | --- | --- | --- |
| `path` | Yes | None | Exact file or directory target. It must be non-empty and cannot contain a NUL byte. Resolution rules are described below. |
| `access` | Yes | None | One of `"deny"`, `"read-only"`, or `"read-write"`. |
| `optional` | No | `false` | If `true`, an absent resolved target produces a warning and is skipped. It does not protect a target created later; restart Blindfold after creating it. |
| `reason` | No | `""` | Human-readable explanation shown by inspection output. It does not change enforcement. |

Access values have these effects:

- `deny` replaces a file with an inaccessible file mount or a directory with an
  inaccessible read-only directory mount. Contents and future descendants of a
  denied directory cannot be traversed from inside the sandbox.
- `read-only` explicitly exposes the canonical target without write access.
  This is useful for documenting intent and for paths that interact with more
  specific rules.
- `read-write` overmounts the canonical file or directory writable. Use this to
  grant access outside the project or to document a writable project path. The
  project root itself is already writable.

### Path forms and expansion

Relative paths are resolved from the directory containing `.blindfold.toml`.
Absolute paths are accepted. Blindfold also supports:

- `~` and `~/path`, expanded from the current user's home directory;
- a complete environment-variable reference such as `$CACHE_DIR` or
  `${CACHE_DIR}`, when its value is a non-empty absolute path.

Environment variables cannot be embedded inside another path. Blindfold does
not evaluate shell expressions, globs, braces, command substitution, quoting,
or pipelines. Examples such as `$HOME/cache`, `secrets/*`, `{one,two}`, and
`$(command)` are rejected instead of interpreted.

Every existing target is resolved through symlinks before validation and
enforcement. Two different configured paths that resolve to the same canonical
target are duplicates and are rejected. `optional = true` only handles a target
that is absent after ordinary path resolution; it does not make an unset or
relative environment variable acceptable, and it does not suppress other path
errors.

### Rule composition and rejected configurations

Blindfold orders restrictions by strength: `deny` is stronger than
`read-only`, which is stronger than `read-write`. Parent and child rules must
not weaken that ordering. In particular:

- a child below a denied parent is rejected as redundant;
- a child cannot be more permissive than its configured parent;
- duplicate canonical targets are rejected;
- `/`, `/proc`, and `/dev` cannot be explicit targets;
- the project root cannot be `deny` or `read-only`;
- a denied path cannot contain the project root or the active policy file;
- a user rule cannot weaken an implicit deny for host control sockets or other
  protected runtime controls;
- the active `.blindfold.toml` may only be explicitly `read-only`; when omitted,
  Blindfold adds that protection automatically.

`read-only` and `read-write` require a regular file or directory. `deny` also
supports other existing filesystem object types because enforcement replaces
the target rather than exposing it. Use `blind explain [agent]` to inspect
expanded paths, canonical targets, skipped optional rules, implicit controls,
and final effective mounts before launch.

### Git behavior

Ordinary Git works when the root repository's `.git` is not denied, including
the supported Git-file indirection used by linked worktrees and submodules.
Setting `git_history = "hidden"` or explicitly denying `.git` hides the
repository history and disables Git
operations such as `git log` and `git show` inside Blindfold. Safe mediated
commits with hidden history are not part of the MVP. Nested repositories that
already live inside the project mount remain usable unless separately denied.

## One-command verified demo

The demo requires only the installed `blind` binary and Bubblewrap. It creates a
disposable project containing only visibly fake fixtures, verifies every policy
boundary inside Blindfold, and removes the project:

```sh
blind demo
```

The command verifies denied file and directory access, readable-but-immutable
reference material, writable project content, a writable external cache, a
private network namespace, hidden Git metadata, and an immutable active policy.
Its complete stable output is recorded in
[`examples/demo-output.txt`](examples/demo-output.txt).

To run those checks and then open a real coding agent in the same policy, use:

```sh
blind demo --codex
blind demo --claude
blind demo --opencode
```

The demo is cleaned up when the checks finish or the selected agent exits. No
demo fixture is tracked in the Blindfold repository.

## MVP non-goals and limitations

Blindfold is not a complete hostile-code sandbox. The MVP does not claim
protection against:

- Linux kernel or Bubblewrap vulnerabilities; root; the trusted host user
  outside the sandbox; or pre-launch mutation of the `blind` binary;
- deliberate mount-namespace, kernel, ptrace, keyring, networking, or
  persistence attacks beyond the tested filesystem boundary;
- values already copied into environment variables, terminal output, generated
  files, remote services, Git commits, or agent chat;
- the selected agent's writable config, authentication, logs, sessions, skills,
  or package cache, unless an explicitly denied child still permits the agent
  to start;
- remote MCP servers, remote agent services, or network services that already
  have host filesystem access;
- hard-link aliases to files beneath a denied directory, or confidentiality of
  filenames and metadata (an exact denied file with multiple hard links is
  rejected at startup);
- dynamic matching of files that do not exist at launch (exact existing paths
  only), or path-level access audit logs;
- safe Git commits while `.git` is denied; or
- hidden-test execution that conceals test source or results.

The host network namespace is retained when `network = "shared"`; network
traffic is neither filtered nor mediated in that mode. With `network =
"isolated"`, Bubblewrap creates a private network namespace without configured
interfaces. Host D-Bus, systemd-user, Docker, Podman,
SSH-agent, and similar discovered control sockets are blocked, but that does not
expand the guarantee beyond the documented filesystem boundary.

## Troubleshooting

- `blind` is not found: add `$HOME/.local/bin` to `PATH`, or invoke
  `$HOME/.local/bin/blind` directly.
- `bwrap`, `fd`/`fdfind`, or `fzf` is missing: rerun `scripts/install.sh` and
  review its displayed package-manager command.
- no supported agent or `go` is found: install Go and at least one of Codex,
  Claude Code, or OpenCode yourself, configure the agent, and rerun the
  installer. Blindfold deliberately installs none of them.
- Bubblewrap reports that namespaces are unavailable: enable unprivileged user
  namespaces according to your distribution's security policy. Blindfold has
  no unsandboxed fallback.
- no policy is found: run `blind init` at the intended project root, then invoke
  Blindfold from that directory or a descendant.
- a required path is missing or invalid: correct the exact policy path, or mark
  a genuinely optional rule `optional = true`; inspect the result with
  `blind explain`.
- Git commands fail: check whether `.git` is denied. Remove that deny only if
  exposing repository metadata is the intended tradeoff.
- the demo reports that Bubblewrap is missing or too old: install Bubblewrap
  0.11.0 or newer, then rerun `blind demo`.
- a filename is still listed: denial means inaccessible, not invisible;
  metadata-only operations such as `stat` may succeed.

## Manual Linux acceptance

Before a release or Build Week claim, build with the repository's declared Go
version; run unit tests, the mandatory Bubblewrap security suite, and `go vet`;
exercise `blind init` cancellation and selection; and run each supported agent
interactively to check terminal I/O, resize, interruption, and exit. Repeat
the fake denied reads with `cat`, Python, and generated Go, confirm a live
allowed edit, compare `blind explain` and `blind dry-run` with the policy, and
confirm terminating the parent terminal ends the sandboxed process tree. Repeat
the checks on every distribution claimed for a release and record the exact
output. The repository currently contains Fedora acceptance evidence. CI builds
Bubblewrap from its pinned source archive on Ubuntu and runs the complete
security suite, but interactive terminal acceptance remains manual.

## License

Blindfold is available under the [MIT License](LICENSE). Bundled dependency
licenses and the separate Bubblewrap runtime acknowledgement are recorded in
[`THIRD_PARTY_NOTICES.md`](THIRD_PARTY_NOTICES.md).
