package policy

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func TestLoadReturnsStrictlyDecodedPolicy(t *testing.T) {
	path := writePolicy(t, `version = 1

[[paths]]
path = ".env"
access = "deny"
optional = true
reason = "local credentials"

[[paths]]
path = "public"
access = "read-only"

[[paths]]
path = "~/.cache/go-build"
access = "read-write"
`)

	policy, err := Load(path)

	if err != nil {
		t.Fatalf("Load() error = %v", err)
	}
	if policy.Version != 1 {
		t.Fatalf("Version = %d, want 1", policy.Version)
	}
	if len(policy.Paths) != 3 {
		t.Fatalf("len(Paths) = %d, want 3", len(policy.Paths))
	}
	expectedFirst := PathRule{Path: ".env", Access: AccessDeny, Optional: true, Reason: "local credentials"}
	if policy.Paths[0] != expectedFirst {
		t.Fatalf("Paths[0] = %#v, want %#v", policy.Paths[0], expectedFirst)
	}
	expectedSecond := PathRule{Path: "public", Access: AccessReadOnly}
	if policy.Paths[1] != expectedSecond {
		t.Fatalf("Paths[1] = %#v, want %#v", policy.Paths[1], expectedSecond)
	}
	expectedThird := PathRule{Path: "~/.cache/go-build", Access: AccessReadWrite}
	if policy.Paths[2] != expectedThird {
		t.Fatalf("Paths[2] = %#v, want %#v", policy.Paths[2], expectedThird)
	}
}

func TestLoadRejectsUnknownFields(t *testing.T) {
	path := writePolicy(t, `version = 1
unexpected = true
`)

	_, err := Load(path)

	if err == nil || !strings.Contains(err.Error(), "unknown fields: unexpected") {
		t.Fatalf("Load() error = %v, want unknown field error", err)
	}
}

func TestLoadRejectsUnsupportedVersion(t *testing.T) {
	path := writePolicy(t, "version = 2\n")

	_, err := Load(path)

	if err == nil || !strings.Contains(err.Error(), "version 2 is unsupported; want 1") {
		t.Fatalf("Load() error = %v, want unsupported version error", err)
	}
}

func TestLoadRejectsMissingVersion(t *testing.T) {
	path := writePolicy(t, "")

	_, err := Load(path)

	if err == nil || !strings.Contains(err.Error(), "version is required") {
		t.Fatalf("Load() error = %v, want required version error", err)
	}
}

func TestLoadRejectsMissingPath(t *testing.T) {
	path := writePolicy(t, `version = 1

[[paths]]
access = "deny"
`)

	_, err := Load(path)

	if err == nil || !strings.Contains(err.Error(), "paths[0]: path is required") {
		t.Fatalf("Load() error = %v, want required path error", err)
	}
}

func TestLoadRejectsEmptyPath(t *testing.T) {
	path := writePolicy(t, `version = 1

[[paths]]
path = ""
access = "deny"
`)

	_, err := Load(path)

	if err == nil || !strings.Contains(err.Error(), "paths[0]: path must not be empty") {
		t.Fatalf("Load() error = %v, want empty path error", err)
	}
}

func TestLoadRejectsUnsupportedAccess(t *testing.T) {
	path := writePolicy(t, `version = 1

[[paths]]
path = ".env"
access = "hide"
`)

	_, err := Load(path)

	if err == nil || !strings.Contains(err.Error(), `paths[0]: access "hide" is unsupported`) {
		t.Fatalf("Load() error = %v, want unsupported access error", err)
	}
}

func TestLoadRejectsMissingAccess(t *testing.T) {
	path := writePolicy(t, `version = 1

[[paths]]
path = ".env"
`)

	_, err := Load(path)

	if err == nil || !strings.Contains(err.Error(), "paths[0]: access is required") {
		t.Fatalf("Load() error = %v, want required access error", err)
	}
}

func TestLoadRejectsNULInPath(t *testing.T) {
	path := writePolicy(t, "version = 1\n\n[[paths]]\npath = \"secret\\u0000name\"\naccess = \"deny\"\n")

	_, err := Load(path)

	if err == nil || !strings.Contains(err.Error(), "paths[0]: path must not contain a NUL byte") {
		t.Fatalf("Load() error = %v, want NUL path error", err)
	}
}

func TestLoadRejectsPolicySymlink(t *testing.T) {
	directory := t.TempDir()
	target := filepath.Join(directory, "policy.toml")
	if err := os.WriteFile(target, []byte("version = 1\n"), 0o600); err != nil {
		t.Fatalf("write policy: %v", err)
	}
	symlink := filepath.Join(directory, ".blindfold.toml")
	if err := os.Symlink(target, symlink); err != nil {
		t.Fatalf("create policy symlink: %v", err)
	}

	_, err := Load(symlink)

	if err == nil || !strings.Contains(err.Error(), "policy must be a regular file") {
		t.Fatalf("Load() error = %v, want regular file error", err)
	}
}

func TestLoadPolicySettingsAndDefaults(t *testing.T) {
	configuredPath := writePolicy(t, "version = 1\n[settings]\nnetwork = \"isolated\"\ngit_history = \"hidden\"\n")
	configured, err := Load(configuredPath)
	if err != nil {
		t.Fatal(err)
	}
	wantConfigured := Settings{Network: NetworkIsolated, GitHistory: GitHistoryHidden}
	if configured.Settings != wantConfigured {
		t.Fatalf("settings = %#v, want %#v", configured.Settings, wantConfigured)
	}

	defaultPath := writePolicy(t, "version = 1\n")
	defaults, err := Load(defaultPath)
	if err != nil {
		t.Fatal(err)
	}
	wantDefaults := Settings{Network: NetworkShared, GitHistory: GitHistoryVisible}
	if defaults.Settings != wantDefaults {
		t.Fatalf("settings = %#v, want %#v", defaults.Settings, wantDefaults)
	}
}

func TestLoadRejectsUnsupportedSettings(t *testing.T) {
	for _, contents := range []string{
		"version = 1\n[settings]\nnetwork = \"filtered\"\n",
		"version = 1\n[settings]\ngit_history = \"partial\"\n",
	} {
		path := writePolicy(t, contents)
		if policy, err := Load(path); err == nil || !reflect.DeepEqual(policy, Policy{}) {
			t.Fatalf("policy = %#v, error = %v", policy, err)
		}
	}
}

func writePolicy(t *testing.T, contents string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), ".blindfold.toml")
	if err := os.WriteFile(path, []byte(contents), 0o600); err != nil {
		t.Fatalf("write policy: %v", err)
	}
	return path
}
