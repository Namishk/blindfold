package sandbox

import (
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func TestPreflightReturnsCanonicalPrerequisites(t *testing.T) {
	fixture := newPreflightFixture(t)
	result, err := checkPreflight(fixture.dependencies("bubblewrap 0.11.0\n", ""))
	if err != nil {
		t.Fatal(err)
	}
	want := PreflightResult{fixture.bwrap, fixture.codex, fixture.codexHome}
	if !reflect.DeepEqual(result, want) {
		t.Fatalf("result = %#v, want %#v", result, want)
	}
	if got := fixture.runArgs; !reflect.DeepEqual(got, []string{fixture.bwrap, "--version"}) {
		t.Fatalf("version command = %#v, want separate vector elements", got)
	}
}

func TestPreflightRejectsMissingExecutable(t *testing.T) {
	for _, missing := range []string{"bwrap", "codex"} {
		t.Run(missing, func(t *testing.T) {
			fixture := newPreflightFixture(t)
			dependencies := fixture.dependencies("bubblewrap 0.11.0", "")
			dependencies.lookPath = func(name string) (string, error) {
				if name == missing {
					return "", errors.New("not found")
				}
				return fixture.executable(name), nil
			}
			result, err := checkPreflight(dependencies)
			if err == nil || !strings.Contains(err.Error(), "find ") || result != (PreflightResult{}) {
				t.Fatalf("result = %#v, error = %v", result, err)
			}
		})
	}
}

func TestPreflightValidatesBubblewrapVersion(t *testing.T) {
	tests := []struct {
		name    string
		output  string
		wantErr string
	}{
		{name: "old", output: "bubblewrap 0.10.9", wantErr: "0.11.0 or newer is required"},
		{name: "equal", output: "bubblewrap 0.11.0"},
		{name: "new patch", output: "bubblewrap 0.11.1"},
		{name: "new major", output: "bubblewrap 1.0.0"},
		{name: "suffix", output: "bubblewrap 0.11.0 build-7"},
		{name: "semantic suffix", output: "bubblewrap 0.11.0-rc.1"},
		{name: "malformed", output: "bwrap version eleven", wantErr: "malformed output"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			fixture := newPreflightFixture(t)
			result, err := checkPreflight(fixture.dependencies(test.output, ""))
			if test.wantErr == "" && err != nil {
				t.Fatal(err)
			}
			if test.wantErr != "" && (err == nil || !strings.Contains(err.Error(), test.wantErr) || result != (PreflightResult{})) {
				t.Fatalf("result = %#v, error = %v, want %q", result, err, test.wantErr)
			}
		})
	}
}

func TestPreflightRejectsBubblewrapVersionCommandFailure(t *testing.T) {
	fixture := newPreflightFixture(t)
	result, err := checkPreflight(fixture.dependencies("", "permission denied"))
	if err == nil || !strings.Contains(err.Error(), "check Bubblewrap version") || result != (PreflightResult{}) {
		t.Fatalf("result = %#v, error = %v", result, err)
	}
}

func TestPreflightUsesAgentStateBeforeUserHome(t *testing.T) {
	fixture := newPreflightFixture(t)
	dependencies := fixture.dependencies("bubblewrap 0.11.0", "")
	dependencies.userHomeDir = func() (string, error) { return "", errors.New("must not be called") }
	result, err := checkPreflight(dependencies)
	if err != nil {
		t.Fatal(err)
	}
	if result.AgentState != fixture.codexHome {
		t.Fatalf("AgentState = %q, want %q", result.AgentState, fixture.codexHome)
	}
}

func TestPreflightResolvesAgentSpecificExecutableAndState(t *testing.T) {
	fixture := newPreflightFixture(t)
	claude := filepath.Join(fixture.root, "bin", "claude")
	claudeState := filepath.Join(fixture.root, "home", ".claude")
	if err := os.WriteFile(claude, nil, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(claudeState, 0o700); err != nil {
		t.Fatal(err)
	}
	dependencies := fixture.dependencies("bubblewrap 0.11.0", "")
	dependencies.lookPath = func(name string) (string, error) {
		if name == "bwrap" {
			return fixture.bwrap, nil
		}
		return claude, nil
	}
	dependencies.lookupEnv = func(string) (string, bool) { return "", false }
	result, err := checkPreflight(dependencies, AgentRequirements{Executable: "claude", DisplayName: "Claude Code", StateEnvironment: "CLAUDE_CONFIG_DIR", DefaultStateDirectory: ".claude"})
	if err != nil {
		t.Fatal(err)
	}
	if result.AgentExecutable != claude || result.AgentState != claudeState {
		t.Fatalf("preflight = %#v, want Claude executable and state", result)
	}
}

func TestPreflightFallsBackToUserCodexDirectory(t *testing.T) {
	fixture := newPreflightFixture(t)
	dependencies := fixture.dependencies("bubblewrap 0.11.0", "")
	dependencies.lookupEnv = func(string) (string, bool) { return "", false }
	dependencies.userHomeDir = func() (string, error) { return fixture.home, nil }
	result, err := checkPreflight(dependencies)
	if err != nil {
		t.Fatal(err)
	}
	if result.AgentState != fixture.codexHome {
		t.Fatalf("AgentState = %q, want %q", result.AgentState, fixture.codexHome)
	}
}

func TestPreflightCanonicalizesSymlinkedAgentState(t *testing.T) {
	fixture := newPreflightFixture(t)
	link := filepath.Join(fixture.root, "codex-link")
	if err := os.Symlink(fixture.codexHome, link); err != nil {
		t.Fatal(err)
	}
	dependencies := fixture.dependencies("bubblewrap 0.11.0", "")
	dependencies.lookupEnv = func(string) (string, bool) { return link, true }
	result, err := checkPreflight(dependencies)
	if err != nil {
		t.Fatal(err)
	}
	if result.AgentState != fixture.codexHome {
		t.Fatalf("AgentState = %q, want canonical %q", result.AgentState, fixture.codexHome)
	}
}

func TestPreflightRejectsInvalidCodexState(t *testing.T) {
	fixture := newPreflightFixture(t)
	file := filepath.Join(fixture.root, "state-file")
	if err := os.WriteFile(file, []byte("fake"), 0o600); err != nil {
		t.Fatal(err)
	}
	tests := []struct{ name, path string }{
		{name: "missing", path: filepath.Join(fixture.root, "missing")},
		{name: "file", path: file},
		{name: "relative", path: "relative-state"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			dependencies := fixture.dependencies("bubblewrap 0.11.0", "")
			dependencies.lookupEnv = func(string) (string, bool) { return test.path, true }
			result, err := checkPreflight(dependencies)
			if err == nil || !strings.Contains(err.Error(), "Codex state") || result != (PreflightResult{}) {
				t.Fatalf("result = %#v, error = %v", result, err)
			}
		})
	}
}

type preflightFixture struct {
	root, home, bwrap, codex, codexHome string
	runArgs                             []string
}

func newPreflightFixture(t *testing.T) *preflightFixture {
	t.Helper()
	root := t.TempDir()
	fixture := &preflightFixture{
		root:      root,
		home:      filepath.Join(root, "home"),
		bwrap:     filepath.Join(root, "bin", "bwrap"),
		codex:     filepath.Join(root, "bin", "codex"),
		codexHome: filepath.Join(root, "home", ".codex"),
	}
	for _, directory := range []string{filepath.Dir(fixture.bwrap), fixture.codexHome} {
		if err := os.MkdirAll(directory, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	for _, executable := range []string{fixture.bwrap, fixture.codex} {
		if err := os.WriteFile(executable, []byte("visibly fake executable"), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	return fixture
}

func (fixture *preflightFixture) executable(name string) string {
	if name == "bwrap" {
		return fixture.bwrap
	}
	return fixture.codex
}

func (fixture *preflightFixture) dependencies(output, runError string) preflightDependencies {
	return preflightDependencies{
		lookPath: func(name string) (string, error) { return fixture.executable(name), nil },
		run: func(executable string, args ...string) ([]byte, error) {
			fixture.runArgs = append([]string{executable}, args...)
			if runError != "" {
				return nil, errors.New(runError)
			}
			return []byte(output), nil
		},
		lookupEnv:   func(string) (string, bool) { return fixture.codexHome, true },
		userHomeDir: func() (string, error) { return fixture.home, nil },
	}
}
