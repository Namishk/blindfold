package sandbox

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
)

type ControlKind string

const (
	ControlKindDBus        ControlKind = "dbus"
	ControlKindSystemdUser ControlKind = "systemd-user"
	ControlKindPodman      ControlKind = "podman"
	ControlKindDocker      ControlKind = "docker"
	ControlKindSSHAgent    ControlKind = "ssh-agent"
)

type ControlPresence string

const (
	ControlPresencePresent ControlPresence = "present"
	ControlPresenceAbsent  ControlPresence = "absent"
)

type ControlTarget struct {
	Kind          ControlKind
	RequestedPath string
	CanonicalPath string
	Presence      ControlPresence
}

type controlCandidate struct {
	kind ControlKind
	path string
}

func DiscoverHostControls() ([]ControlTarget, error) {
	userRuntime := filepath.Join("/run/user", strconv.Itoa(os.Getuid()))
	candidates := []controlCandidate{
		{kind: ControlKindDBus, path: filepath.Join(userRuntime, "bus")},
		{kind: ControlKindSystemdUser, path: filepath.Join(userRuntime, "systemd", "private")},
		{kind: ControlKindPodman, path: filepath.Join(userRuntime, "podman", "podman.sock")},
		{kind: ControlKindDocker, path: "/run/docker.sock"},
		{kind: ControlKindSSHAgent, path: os.Getenv("SSH_AUTH_SOCK")},
	}
	return discoverHostControls(candidates)
}

func discoverHostControls(candidates []controlCandidate) ([]ControlTarget, error) {
	targets := make([]ControlTarget, 0, len(candidates))
	for _, candidate := range candidates {
		target := ControlTarget{Kind: candidate.kind, RequestedPath: candidate.path, Presence: ControlPresenceAbsent}
		if candidate.path == "" {
			targets = append(targets, target)
			continue
		}
		if !filepath.IsAbs(candidate.path) || filepath.Clean(candidate.path) != candidate.path {
			return nil, fmt.Errorf("discover %s control %q: path must be a clean absolute path", candidate.kind, candidate.path)
		}
		_, err := os.Lstat(candidate.path)
		if errors.Is(err, os.ErrNotExist) {
			targets = append(targets, target)
			continue
		}
		if err != nil {
			return nil, fmt.Errorf("inspect %s control %s: %w", candidate.kind, candidate.path, err)
		}
		canonical, err := filepath.EvalSymlinks(candidate.path)
		if err != nil {
			return nil, fmt.Errorf("resolve %s control %s: %w", candidate.kind, candidate.path, err)
		}
		info, err := os.Stat(canonical)
		if err != nil {
			return nil, fmt.Errorf("inspect %s control endpoint %s: %w", candidate.kind, canonical, err)
		}
		if info.Mode()&os.ModeSocket == 0 {
			return nil, fmt.Errorf("inspect %s control endpoint %s: expected a Unix socket", candidate.kind, canonical)
		}
		target.CanonicalPath = canonical
		target.Presence = ControlPresencePresent
		targets = append(targets, target)
	}
	return targets, nil
}

func ImplicitControlDenyPaths(targets []ControlTarget) []string {
	paths := make([]string, 0, len(targets))
	seen := make(map[string]struct{}, len(targets))
	for _, target := range targets {
		if target.Presence != ControlPresencePresent || target.CanonicalPath == "" {
			continue
		}
		if _, exists := seen[target.CanonicalPath]; exists {
			continue
		}
		seen[target.CanonicalPath] = struct{}{}
		paths = append(paths, target.CanonicalPath)
	}
	return paths
}
