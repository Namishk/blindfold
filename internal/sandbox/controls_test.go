package sandbox

import (
	"net"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"blindfold/internal/policy"
)

func TestControlDiscoveryPreservesNamedTargetsAndDeduplicatesAliases(t *testing.T) {
	root := t.TempDir()
	socket := filepath.Join(root, "control.sock")
	listener, err := net.Listen("unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	alias := filepath.Join(root, "docker.sock")
	if err := os.Symlink(socket, alias); err != nil {
		t.Fatal(err)
	}
	missing := filepath.Join(root, "missing.sock")
	candidates := []controlCandidate{
		{kind: ControlKindDBus, path: socket},
		{kind: ControlKindSystemdUser, path: missing},
		{kind: ControlKindPodman, path: socket},
		{kind: ControlKindDocker, path: alias},
		{kind: ControlKindSSHAgent, path: ""},
	}
	got, err := discoverHostControls(candidates)
	if err != nil {
		t.Fatal(err)
	}
	want := []ControlTarget{
		{Kind: ControlKindDBus, RequestedPath: socket, CanonicalPath: socket, Presence: ControlPresencePresent},
		{Kind: ControlKindSystemdUser, RequestedPath: missing, Presence: ControlPresenceAbsent},
		{Kind: ControlKindPodman, RequestedPath: socket, CanonicalPath: socket, Presence: ControlPresencePresent},
		{Kind: ControlKindDocker, RequestedPath: alias, CanonicalPath: socket, Presence: ControlPresencePresent},
		{Kind: ControlKindSSHAgent, Presence: ControlPresenceAbsent},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("targets = %#v, want %#v", got, want)
	}
	paths := ImplicitControlDenyPaths(got)
	if !reflect.DeepEqual(paths, []string{socket}) {
		t.Fatalf("deny paths = %#v, want one canonical alias", paths)
	}
	paths[0] = "mutated"
	if got[0].CanonicalPath != socket {
		t.Fatalf("deny path result aliases input: %#v", got)
	}
}

func TestControlDiscoveryRejectsInvalidPathsAndTypes(t *testing.T) {
	root := t.TempDir()
	regular := filepath.Join(root, "regular")
	if err := os.WriteFile(regular, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	directory := filepath.Join(root, "directory")
	if err := os.Mkdir(directory, 0o700); err != nil {
		t.Fatal(err)
	}
	loop := filepath.Join(root, "loop")
	if err := os.Symlink(loop, loop); err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		name, path string
	}{
		{name: "relative SSH", path: "agent.sock"},
		{name: "regular file", path: regular},
		{name: "directory", path: directory},
		{name: "symlink loop", path: loop},
	} {
		t.Run(test.name, func(t *testing.T) {
			got, err := discoverHostControls([]controlCandidate{{kind: ControlKindSSHAgent, path: test.path}})
			if err == nil || got != nil || !strings.Contains(err.Error(), string(ControlKindSSHAgent)) {
				t.Fatalf("targets = %#v, error = %v", got, err)
			}
		})
	}
}

func TestControlDenyPathsEnforcePolicyWeakerRuleInvariant(t *testing.T) {
	root := t.TempDir()
	project := filepath.Join(root, "project")
	if err := os.Mkdir(project, 0o700); err != nil {
		t.Fatal(err)
	}
	policyPath := filepath.Join(project, ".blindfold.toml")
	if err := os.WriteFile(policyPath, []byte("version = 1"), 0o600); err != nil {
		t.Fatal(err)
	}
	socket := filepath.Join(root, "control.sock")
	listener, err := net.Listen("unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	targets, err := discoverHostControls([]controlCandidate{{kind: ControlKindDocker, path: socket}})
	if err != nil {
		t.Fatal(err)
	}
	implicit := ImplicitControlDenyPaths(targets)
	for _, access := range []policy.Access{policy.AccessReadOnly, policy.AccessReadWrite} {
		rule := policy.ResolvedPathRule{
			Rule:          policy.PathRule{Path: socket, Access: access},
			AbsolutePath:  socket,
			CanonicalPath: socket,
		}
		if _, err := policy.Validate([]policy.ResolvedPathRule{rule}, project, policyPath, implicit); err == nil {
			t.Fatalf("access %s error = %v", access, err)
		}
	}
}
