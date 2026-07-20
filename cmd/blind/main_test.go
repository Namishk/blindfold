package main

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"

	"blindfold/internal/initui"
	"blindfold/internal/policy"
	"blindfold/internal/sandbox"
)

func TestHelpDoesNotRequirePolicy(t *testing.T) {
	var stdout bytes.Buffer
	var stderr bytes.Buffer

	exitCode := run([]string{"--help"}, &stdout, &stderr)

	if exitCode != 0 {
		t.Fatalf("exit code = %d, want 0", exitCode)
	}
	const expected = `Usage:
  blind init [project]
  blind demo [--codex|--claude|--opencode]
  blind codex [arguments...]
  blind claude [arguments...]
  blind opencode [arguments...]
  blind explain [agent]
  blind dry-run [agent] [arguments...]
  blind version

Blindfold runs coding agents with repository-selected paths made inaccessible.
`
	if stdout.String() != expected {
		t.Fatalf("stdout = %q, want %q", stdout.String(), expected)
	}
	if stderr.String() != "" {
		t.Fatalf("stderr = %q, want empty", stderr.String())
	}
}

func TestCommandHelpDoesNotRequirePolicy(t *testing.T) {
	tests := []struct {
		args []string
		want string
	}{
		{args: []string{"help", "init"}, want: "Usage: blind init [project]\n\nCreate .blindfold.toml using the interactive path selector.\n"},
		{args: []string{"demo", "--help"}, want: "Usage: blind demo [--codex|--claude|--opencode]\n\nCreate a disposable project and verify filesystem, Git, and network restrictions.\n"},
		{args: []string{"codex", "--help"}, want: "Usage: blind codex [arguments...]\n\nRun Codex inside the Blindfold sandbox and forward all arguments unchanged.\n"},
		{args: []string{"claude", "--help"}, want: "Usage: blind claude [arguments...]\n\nRun Claude Code inside the Blindfold sandbox and forward all arguments unchanged.\n"},
		{args: []string{"opencode", "--help"}, want: "Usage: blind opencode [arguments...]\n\nRun OpenCode inside the Blindfold sandbox and forward all arguments unchanged.\n"},
		{args: []string{"explain", "-h"}, want: "Usage: blind explain [agent]\n\nDescribe the resolved policy and sandbox plan without launching an agent. The agent defaults to codex.\n"},
		{args: []string{"dry-run", "--help"}, want: "Usage: blind dry-run [agent] [arguments...]\n\nRender the complete sandbox command without executing it. The agent defaults to codex.\n"},
		{args: []string{"version", "-h"}, want: "Usage: blind version\n\nPrint the Blindfold, Go, and supported policy versions.\n"},
	}
	for _, test := range tests {
		t.Run(strings.Join(test.args, " "), func(t *testing.T) {
			var stdout bytes.Buffer
			var stderr bytes.Buffer
			exitCode := runWithDependencies(test.args, &stdout, &stderr, commandDependencies{})
			if exitCode != 0 || stdout.String() != test.want || stderr.String() != "" {
				t.Fatalf("exit = %d, stdout = %q, stderr = %q", exitCode, stdout.String(), stderr.String())
			}
		})
	}
}

func TestSupportedAgentProfilesSelectExecutableStateAndLaunchArguments(t *testing.T) {
	tests := []struct {
		name, executable, stateEnvironment, stateSuffix, defaultState string
		launchArgs                                                    []string
	}{
		{name: "codex", executable: "codex", stateEnvironment: "CODEX_HOME", defaultState: ".codex", launchArgs: []string{"--dangerously-bypass-approvals-and-sandbox"}},
		{name: "claude", executable: "claude", stateEnvironment: "CLAUDE_CONFIG_DIR", defaultState: ".claude", launchArgs: []string{"--dangerously-skip-permissions"}},
		{name: "opencode", executable: "opencode", stateEnvironment: "XDG_DATA_HOME", stateSuffix: "opencode", defaultState: ".local/share/opencode"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			profile := profileForAgent(test.name)
			if profile.requirements.Executable != test.executable || profile.requirements.StateEnvironment != test.stateEnvironment || profile.requirements.StateEnvironmentSuffix != test.stateSuffix || profile.requirements.DefaultStateDirectory != test.defaultState {
				t.Fatalf("requirements = %#v", profile.requirements)
			}
			if !reflect.DeepEqual(profile.launchArgs, test.launchArgs) {
				t.Fatalf("launch args = %#v, want %#v", profile.launchArgs, test.launchArgs)
			}
		})
	}
}

func TestDryRunSelectsNamedAgentWithoutForwardingSelector(t *testing.T) {
	for _, test := range []struct {
		input, wantArgs []string
		wantAgent       string
	}{
		{input: []string{"claude", "hello"}, wantAgent: "claude", wantArgs: []string{"hello"}},
		{input: []string{"opencode", "run", "hello"}, wantAgent: "opencode", wantArgs: []string{"run", "hello"}},
		{input: []string{"exec", "hello"}, wantAgent: "codex", wantArgs: []string{"exec", "hello"}},
	} {
		agent, args := dryRunAgentArgs(test.input)
		if agent != test.wantAgent || !reflect.DeepEqual(args, test.wantArgs) {
			t.Fatalf("input %#v produced (%q, %#v), want (%q, %#v)", test.input, agent, args, test.wantAgent, test.wantArgs)
		}
	}
}

func TestNamedAgentDependenciesUseProfilePreflightAndCompiler(t *testing.T) {
	var requirements sandbox.AgentRequirements
	var launchArgs []string
	dependencies := commandDependencies{
		checkAgent: func(got sandbox.AgentRequirements) (sandbox.PreflightResult, error) {
			requirements = got
			return sandbox.PreflightResult{}, nil
		},
		buildAgent: func(_ sandbox.Plan, _, _ string, gotLaunch, _ []string, _ []sandbox.GitTarget) (sandbox.Plan, error) {
			launchArgs = append([]string(nil), gotLaunch...)
			return sandbox.Plan{}, nil
		},
	}
	configured := dependenciesForAgent("claude", dependencies, false)
	if _, err := configured.checkPreflight(); err != nil {
		t.Fatal(err)
	}
	if _, err := configured.buildBubblewrap(sandbox.Plan{}, "", "", nil, nil); err != nil {
		t.Fatal(err)
	}
	if requirements.Executable != "claude" || requirements.DefaultStateDirectory != ".claude" {
		t.Fatalf("requirements = %#v", requirements)
	}
	if !reflect.DeepEqual(launchArgs, []string{"--dangerously-skip-permissions"}) {
		t.Fatalf("launch args = %#v", launchArgs)
	}
}

func TestHelpAndCommandArgumentErrorsAreLiteral(t *testing.T) {
	tests := []struct {
		args []string
		want string
	}{
		{args: []string{"help", "unknown"}, want: "blind: help accepts one command: init, demo, codex, claude, opencode, explain, dry-run, or version\n"},
		{args: []string{"--help", "extra"}, want: "blind: --help does not accept arguments\n"},
		{args: []string{"explain", "extra"}, want: "blind: explain accepts one optional agent: codex, claude, or opencode\n"},
	}
	for _, test := range tests {
		t.Run(strings.Join(test.args, " "), func(t *testing.T) {
			var stdout bytes.Buffer
			var stderr bytes.Buffer
			exitCode := runWithDependencies(test.args, &stdout, &stderr, commandDependencies{})
			if exitCode != 2 || stdout.Len() != 0 || stderr.String() != test.want {
				t.Fatalf("exit = %d, stdout = %q, stderr = %q", exitCode, stdout.String(), stderr.String())
			}
		})
	}
}

func TestDisposableProjectCLIWorkflow(t *testing.T) {
	project := t.TempDir()
	secretPath := filepath.Join(project, "secret.txt")
	if err := os.WriteFile(secretPath, []byte("smoke-secret-must-not-appear"), 0o600); err != nil {
		t.Fatal(err)
	}
	codexHome := filepath.Join(project, ".codex-state")
	if err := os.Mkdir(codexHome, 0o700); err != nil {
		t.Fatal(err)
	}

	runnerCalls := 0
	var launched sandbox.Plan
	runnerSentinel := errors.New("sentinel: fake runner did not exec")
	dependencies := productionDependencies()
	dependencies.stdin = strings.NewReader("")
	dependencies.initProject = func(selectedProject string, _ io.Reader, _, _ io.Writer) error {
		if selectedProject != project {
			t.Fatalf("init project = %q, want %q", selectedProject, project)
		}
		const contents = `version = 1

[[paths]]
path = "secret.txt"
access = "deny"

[[paths]]
path = "optional-missing"
access = "deny"
optional = true
`
		return os.WriteFile(filepath.Join(selectedProject, ".blindfold.toml"), []byte(contents), 0o644)
	}
	dependencies.getwd = func() (string, error) { return project, nil }
	dependencies.userHomeDir = func() (string, error) { return project, nil }
	dependencies.lookupEnv = func(string) (string, bool) { return "", false }
	dependencies.discoverControls = func() ([]sandbox.ControlTarget, error) { return nil, nil }
	dependencies.discoverGit = func(string, sandbox.GitMode) (sandbox.GitMetadata, error) { return sandbox.GitMetadata{}, nil }
	preflight := func() (sandbox.PreflightResult, error) {
		return sandbox.PreflightResult{BubblewrapExecutable: "/fake/bwrap", AgentExecutable: "/fake/codex", AgentState: codexHome}, nil
	}
	dependencies.checkPreflight = preflight
	dependencies.inspectPreflight = preflight
	dependencies.runPlan = func(plan sandbox.Plan) error {
		runnerCalls++
		launched = plan
		return runnerSentinel
	}

	var stdout bytes.Buffer
	var stderr bytes.Buffer
	if exitCode := runWithDependencies([]string{"init", project}, &stdout, &stderr, dependencies); exitCode != 0 {
		t.Fatalf("init exit = %d, stdout = %q, stderr = %q", exitCode, stdout.String(), stderr.String())
	}
	if _, err := policy.Load(filepath.Join(project, ".blindfold.toml")); err != nil {
		t.Fatalf("load initialized policy: %v", err)
	}

	stdout.Reset()
	stderr.Reset()
	if exitCode := runWithDependencies([]string{"explain"}, &stdout, &stderr, dependencies); exitCode != 0 {
		t.Fatalf("explain exit = %d, stderr = %q", exitCode, stderr.String())
	}
	if runnerCalls != 0 || !strings.Contains(stdout.String(), "Policy: "+filepath.Join(project, ".blindfold.toml")) || strings.Contains(stdout.String(), "smoke-secret-must-not-appear") {
		t.Fatalf("explain runner calls = %d, stdout = %q", runnerCalls, stdout.String())
	}
	if !strings.Contains(stderr.String(), "blind: warning:") {
		t.Fatalf("explain stderr = %q, want optional-path warning", stderr.String())
	}

	stdout.Reset()
	stderr.Reset()
	forwarded := []string{"exec", "two words", "$LITERAL"}
	if exitCode := runWithDependencies(append([]string{"dry-run"}, forwarded...), &stdout, &stderr, dependencies); exitCode != 0 {
		t.Fatalf("dry-run exit = %d, stderr = %q", exitCode, stderr.String())
	}
	if runnerCalls != 0 || !strings.Contains(stdout.String(), "Command:") || strings.Contains(stdout.String(), "two words") || !strings.Contains(stderr.String(), "blind: warning:") {
		t.Fatalf("dry-run runner calls = %d, stdout = %q, stderr = %q", runnerCalls, stdout.String(), stderr.String())
	}

	stdout.Reset()
	stderr.Reset()
	exitCode := runWithDependencies(append([]string{"codex"}, forwarded...), &stdout, &stderr, dependencies)
	if exitCode != 4 || runnerCalls != 1 || !strings.Contains(stderr.String(), runnerSentinel.Error()) {
		t.Fatalf("codex exit = %d, runner calls = %d, stderr = %q", exitCode, runnerCalls, stderr.String())
	}
	wantTail := append([]string{"--", "/fake/codex", "--dangerously-bypass-approvals-and-sandbox"}, forwarded...)
	if len(launched.Args) < len(wantTail) || !reflect.DeepEqual(launched.Args[len(launched.Args)-len(wantTail):], wantTail) {
		t.Fatalf("launched argv = %#v, want tail %#v", launched.Args, wantTail)
	}
}

func TestInitDispatchesOptionalProject(t *testing.T) {
	input := strings.NewReader("yes\n")
	dependencies := commandDependencies{initProject: func(project string, gotInput io.Reader, stdout, stderr io.Writer) error {
		if project != "project" || gotInput != input || stdout == nil || stderr == nil {
			t.Fatalf("init inputs = (%q, %v, %v)", project, stdout, stderr)
		}
		return nil
	}, stdin: input}
	var stdout bytes.Buffer
	var stderr bytes.Buffer
	if exit := runWithDependencies([]string{"init", "project"}, &stdout, &stderr, dependencies); exit != 0 || stdout.Len() != 0 || stderr.Len() != 0 {
		t.Fatalf("exit = %d, stdout = %q, stderr = %q", exit, stdout.String(), stderr.String())
	}
}

func TestInitUsesInjectedInputAndCancellationSucceeds(t *testing.T) {
	input := strings.NewReader("no\n")
	dependencies := commandDependencies{
		stdin: input,
		initProject: func(_ string, got io.Reader, _, _ io.Writer) error {
			if got != input {
				t.Fatalf("input = %v, want injected reader", got)
			}
			return initui.ErrCancelled
		},
	}
	var stdout bytes.Buffer
	var stderr bytes.Buffer
	if exitCode := runWithDependencies([]string{"init"}, &stdout, &stderr, dependencies); exitCode != 0 || stdout.Len() != 0 || stderr.Len() != 0 {
		t.Fatalf("exit = %d, stdout = %q, stderr = %q", exitCode, stdout.String(), stderr.String())
	}
}

func TestInitFailureExitCategories(t *testing.T) {
	tests := []struct {
		name string
		err  error
		want int
	}{
		{name: "missing dependency", err: fmt.Errorf("find fzf executable: %w", exec.ErrNotFound), want: 3},
		{name: "pre-execution failure", err: errors.New("create policy: disk full"), want: 4},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			dependencies := commandDependencies{initProject: func(string, io.Reader, io.Writer, io.Writer) error { return test.err }}
			var stderr bytes.Buffer
			exitCode := runWithDependencies([]string{"init"}, io.Discard, &stderr, dependencies)
			if exitCode != test.want || stderr.String() != "blind: "+test.err.Error()+"\n" {
				t.Fatalf("exit = %d, stderr = %q", exitCode, stderr.String())
			}
		})
	}
}

func TestCodexCommandBuildsAndRunsCompletePlan(t *testing.T) {
	const project = "/workspace/project"
	const workingDirectory = "/workspace/project/nested"
	const policyPath = "/workspace/project/.blindfold.toml"
	const controlPath = "/run/user/1000/bus"
	const gitDeny = "/workspace/git-deny"
	const gitWritable = "/workspace/git-writable"
	wantForwarded := []string{"exec", "two words", "$HOME", `"quoted"`, "--", "-C", "/literal-after-separator"}
	wantOrder := []string{"getwd", "canonical-cwd", "find", "canonical-root", "canonical-policy", "load", "home", "resolve", "controls", "git", "validate-policy", "preflight", "validate-args", "build-plan", "build-bwrap", "runner"}
	var order []string
	record := func(step string) { order = append(order, step) }
	resolvedGit := policy.ResolvedPathRule{
		Rule:          policy.PathRule{Path: ".git", Access: policy.AccessDeny},
		AbsolutePath:  project + "/.git",
		CanonicalPath: project + "/.git",
	}
	logical := sandbox.Plan{Executable: "/usr/bin/bwrap", Mounts: []sandbox.MountExplanation{{Operation: sandbox.MountBaseHostReadOnly}}}
	complete := sandbox.Plan{Executable: "/usr/bin/bwrap", Args: []string{"--complete"}, Mounts: []sandbox.MountExplanation{{Operation: sandbox.MountBaseHostReadOnly}}}
	dependencies := commandDependencies{
		getwd: func() (string, error) { record("getwd"); return workingDirectory, nil },
		evalSymlinks: func(path string) (string, error) {
			switch path {
			case workingDirectory:
				record("canonical-cwd")
			case project:
				record("canonical-root")
			case policyPath:
				record("canonical-policy")
			}
			return path, nil
		},
		findPolicy: func(start string) (string, string, error) { record("find"); return policyPath, project, nil },
		loadPolicy: func(string) (policy.Policy, error) {
			record("load")
			return policy.Policy{Version: 1, Paths: []policy.PathRule{resolvedGit.Rule}}, nil
		},
		userHomeDir: func() (string, error) { record("home"); return "/home/test", nil },
		lookupEnv:   func(string) (string, bool) { return "", false },
		resolvePath: func(rule policy.PathRule, _, _ string, _ policy.EnvironmentLookup) (policy.ResolvedPathRule, error) {
			record("resolve")
			return resolvedGit, nil
		},
		discoverControls: func() ([]sandbox.ControlTarget, error) {
			record("controls")
			return []sandbox.ControlTarget{{CanonicalPath: controlPath, Presence: sandbox.ControlPresencePresent}}, nil
		},
		discoverGit: func(root string, mode sandbox.GitMode) (sandbox.GitMetadata, error) {
			record("git")
			if root != project || mode != sandbox.GitModeDenied {
				t.Fatalf("Git discovery = (%q, %q)", root, mode)
			}
			return sandbox.GitMetadata{ExternalTargets: []sandbox.GitTarget{{Path: gitDeny, Disposition: sandbox.GitTargetDispositionDeny}, {Path: gitWritable, Disposition: sandbox.GitTargetDispositionWritable}}}, nil
		},
		validatePolicy: func(rules []policy.ResolvedPathRule, root, activePolicy string, implicit []string) (policy.EffectivePolicy, error) {
			record("validate-policy")
			if !reflect.DeepEqual(rules, []policy.ResolvedPathRule{resolvedGit}) || root != project || activePolicy != policyPath || !reflect.DeepEqual(implicit, []string{controlPath, gitDeny}) {
				t.Fatalf("policy validation inputs = (%#v, %q, %q, %#v)", rules, root, activePolicy, implicit)
			}
			return policy.EffectivePolicy{}, nil
		},
		checkPreflight: func() (sandbox.PreflightResult, error) {
			record("preflight")
			return sandbox.PreflightResult{BubblewrapExecutable: "/usr/bin/bwrap", AgentExecutable: "/usr/bin/codex", AgentState: "/home/test/.codex"}, nil
		},
		validateArgs: func(args []string, cwd, root string) ([]string, error) {
			record("validate-args")
			if !reflect.DeepEqual(args, wantForwarded) || cwd != workingDirectory || root != project {
				t.Fatalf("argument validation inputs")
			}
			return append([]string(nil), args...), nil
		},
		buildPlan: func(executable, root, codexHome string, _ policy.EffectivePolicy) (sandbox.Plan, error) {
			record("build-plan")
			return logical, nil
		},
		buildBubblewrap: func(gotLogical sandbox.Plan, codexExecutable, cwd string, args []string, targets []sandbox.GitTarget) (sandbox.Plan, error) {
			record("build-bwrap")
			wantTargets := []sandbox.GitTarget{{Path: gitWritable, Disposition: sandbox.GitTargetDispositionWritable}}
			if !reflect.DeepEqual(gotLogical, logical) || codexExecutable != "/usr/bin/codex" || cwd != workingDirectory || !reflect.DeepEqual(args, wantForwarded) || !reflect.DeepEqual(targets, wantTargets) {
				t.Fatalf("Bubblewrap compiler inputs")
			}
			return complete, nil
		},
		runPlan: func(plan sandbox.Plan) error {
			record("runner")
			if !reflect.DeepEqual(plan, complete) {
				t.Fatalf("runner plan = %#v", plan)
			}
			return errors.New("runner returned sentinel")
		},
	}
	var stdout bytes.Buffer
	var stderr bytes.Buffer
	exitCode := runWithDependencies(append([]string{"codex"}, wantForwarded...), &stdout, &stderr, dependencies)
	if exitCode != 4 || !reflect.DeepEqual(order, wantOrder) {
		t.Fatalf("exit = %d, order = %#v, want %#v", exitCode, order, wantOrder)
	}
	if stdout.String() != "" || stderr.String() != "blind: runner returned sentinel\n" {
		t.Fatalf("stdout = %q, stderr = %q", stdout.String(), stderr.String())
	}
}

func TestInvalidPolicyDoesNotLaunch(t *testing.T) {
	tests := []struct {
		name   string
		change func(*commandDependencies)
		want   string
	}{
		{name: "find", change: func(deps *commandDependencies) {
			deps.findPolicy = func(string) (string, string, error) { return "", "", errors.New("find rejected") }
		}, want: "blind: find rejected\n"},
		{name: "load", change: func(deps *commandDependencies) {
			deps.loadPolicy = func(string) (policy.Policy, error) { return policy.Policy{}, errors.New("load rejected") }
		}, want: "blind: load rejected\n"},
		{name: "resolve", change: func(deps *commandDependencies) {
			deps.resolvePath = func(policy.PathRule, string, string, policy.EnvironmentLookup) (policy.ResolvedPathRule, error) {
				return policy.ResolvedPathRule{}, errors.New("resolve rejected")
			}
		}, want: "blind: resolve policy rule 1: resolve rejected\n"},
		{name: "validate", change: func(deps *commandDependencies) {
			deps.validatePolicy = func([]policy.ResolvedPathRule, string, string, []string) (policy.EffectivePolicy, error) {
				return policy.EffectivePolicy{}, errors.New("validate rejected")
			}
		}, want: "blind: validate rejected\n"},
		{name: "outside arguments", change: func(deps *commandDependencies) {
			deps.validateArgs = func([]string, string, string) ([]string, error) {
				return nil, errors.New("Codex directory is outside project")
			}
		}, want: "blind: Codex directory is outside project\n"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			buildCalls := 0
			deps := validFakeCommandDependencies()
			deps.buildPlan = func(string, string, string, policy.EffectivePolicy) (sandbox.Plan, error) {
				buildCalls++
				return sandbox.Plan{}, nil
			}
			deps.buildBubblewrap = func(sandbox.Plan, string, string, []string, []sandbox.GitTarget) (sandbox.Plan, error) {
				buildCalls++
				return sandbox.Plan{}, nil
			}
			deps.runPlan = func(sandbox.Plan) error { t.Fatal("runner called after invalid policy"); return nil }
			test.change(&deps)
			var stdout bytes.Buffer
			var stderr bytes.Buffer
			exitCode := runWithDependencies([]string{"codex", "-C", "outside"}, &stdout, &stderr, deps)
			if exitCode != 2 || buildCalls != 0 || stdout.String() != "" || stderr.String() != test.want {
				t.Fatalf("exit = %d, builds = %d, stdout = %q, stderr = %q", exitCode, buildCalls, stdout.String(), stderr.String())
			}
		})
	}
}

func validFakeCommandDependencies() commandDependencies {
	const root = "/workspace/project"
	const policyPath = root + "/.blindfold.toml"
	return commandDependencies{
		getwd:        func() (string, error) { return root, nil },
		evalSymlinks: func(path string) (string, error) { return path, nil },
		userHomeDir:  func() (string, error) { return "/home/test", nil },
		lookupEnv:    func(string) (string, bool) { return "", false },
		findPolicy:   func(string) (string, string, error) { return policyPath, root, nil },
		loadPolicy: func(string) (policy.Policy, error) {
			return policy.Policy{Version: 1, Paths: []policy.PathRule{{Path: "secret", Access: policy.AccessDeny}}}, nil
		},
		resolvePath: func(rule policy.PathRule, _ string, _ string, _ policy.EnvironmentLookup) (policy.ResolvedPathRule, error) {
			return policy.ResolvedPathRule{Rule: rule, AbsolutePath: root + "/secret", CanonicalPath: root + "/secret"}, nil
		},
		discoverControls: func() ([]sandbox.ControlTarget, error) { return nil, nil },
		discoverGit:      func(string, sandbox.GitMode) (sandbox.GitMetadata, error) { return sandbox.GitMetadata{}, nil },
		validatePolicy: func([]policy.ResolvedPathRule, string, string, []string) (policy.EffectivePolicy, error) {
			return policy.EffectivePolicy{}, nil
		},
		checkPreflight: func() (sandbox.PreflightResult, error) {
			return sandbox.PreflightResult{BubblewrapExecutable: "/usr/bin/bwrap", AgentExecutable: "/usr/bin/codex", AgentState: "/home/test/.codex"}, nil
		},
		validateArgs: func(args []string, _ string, _ string) ([]string, error) { return append([]string(nil), args...), nil },
	}
}

func TestPolicySettingsReachGitDiscoveryAndSandboxPlan(t *testing.T) {
	dependencies := validFakeCommandDependencies()
	dependencies.loadPolicy = func(string) (policy.Policy, error) {
		return policy.Policy{Version: 1, Settings: policy.Settings{Network: policy.NetworkIsolated, GitHistory: policy.GitHistoryHidden}}, nil
	}
	dependencies.resolvePath = func(rule policy.PathRule, root, _ string, _ policy.EnvironmentLookup) (policy.ResolvedPathRule, error) {
		absolute := filepath.Join(root, rule.Path)
		return policy.ResolvedPathRule{Rule: rule, AbsolutePath: absolute, CanonicalPath: absolute}, nil
	}
	dependencies.discoverGit = func(_ string, mode sandbox.GitMode) (sandbox.GitMetadata, error) {
		if mode != sandbox.GitModeDenied {
			t.Fatalf("Git mode = %q, want denied", mode)
		}
		return sandbox.GitMetadata{}, nil
	}
	dependencies.validatePolicy = func(rules []policy.ResolvedPathRule, _, _ string, _ []string) (policy.EffectivePolicy, error) {
		if len(rules) != 1 || rules[0].Rule.Path != ".git" || rules[0].Rule.Access != policy.AccessDeny {
			t.Fatalf("rules = %#v, want generated .git deny", rules)
		}
		return policy.EffectivePolicy{}, nil
	}
	dependencies.buildPlan = func(string, string, string, policy.EffectivePolicy) (sandbox.Plan, error) {
		return sandbox.Plan{Executable: "/usr/bin/bwrap"}, nil
	}
	dependencies.buildBubblewrap = func(logical sandbox.Plan, _ string, _ string, _ []string, _ []sandbox.GitTarget) (sandbox.Plan, error) {
		if logical.Network != sandbox.NetworkIsolated {
			t.Fatalf("network = %q, want isolated", logical.Network)
		}
		return sandbox.Plan{Executable: "/usr/bin/bwrap"}, nil
	}
	dependencies.runPlan = func(sandbox.Plan) error { return errors.New("runner returned") }
	if exitCode := runWithDependencies([]string{"codex"}, io.Discard, io.Discard, dependencies); exitCode != 4 {
		t.Fatalf("exit = %d, want runner failure", exitCode)
	}
}

func TestCodexCommandDependencyFailureDoesNotLaunch(t *testing.T) {
	dependencies := validFakeCommandDependencies()
	dependencies.checkPreflight = func() (sandbox.PreflightResult, error) {
		return sandbox.PreflightResult{}, errors.New("Bubblewrap unavailable")
	}
	buildCalls := 0
	dependencies.buildPlan = func(string, string, string, policy.EffectivePolicy) (sandbox.Plan, error) {
		buildCalls++
		return sandbox.Plan{}, nil
	}
	dependencies.buildBubblewrap = func(sandbox.Plan, string, string, []string, []sandbox.GitTarget) (sandbox.Plan, error) {
		buildCalls++
		return sandbox.Plan{}, nil
	}
	dependencies.runPlan = func(sandbox.Plan) error { t.Fatal("runner called after dependency failure"); return nil }
	var stdout bytes.Buffer
	var stderr bytes.Buffer
	exitCode := runWithDependencies([]string{"codex"}, &stdout, &stderr, dependencies)
	if exitCode != 3 || buildCalls != 0 || stdout.String() != "" || stderr.String() != "blind: Bubblewrap unavailable\n" {
		t.Fatalf("exit = %d, builds = %d, stdout = %q, stderr = %q", exitCode, buildCalls, stdout.String(), stderr.String())
	}
}

func TestCodexCommandWritesOptionalWarningsBeforeRunner(t *testing.T) {
	dependencies := validFakeCommandDependencies()
	logical := sandbox.Plan{Executable: "/usr/bin/bwrap", Mounts: []sandbox.MountExplanation{{Operation: sandbox.MountBaseHostReadOnly}}}
	complete := sandbox.Plan{
		Executable: "/usr/bin/bwrap",
		Args:       []string{"--complete"},
		Mounts:     logical.Mounts,
		Warnings:   []string{"first optional path is missing", "second optional path is missing"},
	}
	dependencies.buildPlan = func(string, string, string, policy.EffectivePolicy) (sandbox.Plan, error) { return logical, nil }
	dependencies.buildBubblewrap = func(sandbox.Plan, string, string, []string, []sandbox.GitTarget) (sandbox.Plan, error) {
		return complete, nil
	}
	runnerCalls := 0
	dependencies.runPlan = func(sandbox.Plan) error { runnerCalls++; return errors.New("runner returned") }
	var stderr bytes.Buffer
	exitCode := runWithDependencies([]string{"codex"}, io.Discard, &stderr, dependencies)
	const want = "blind: warning: first optional path is missing\nblind: warning: second optional path is missing\nblind: runner returned\n"
	if exitCode != 4 || runnerCalls != 1 || stderr.String() != want {
		t.Fatalf("exit = %d, runner calls = %d, stderr = %q", exitCode, runnerCalls, stderr.String())
	}
}

func TestCodexCommandWarningWriteFailureClosesDescriptorsWithoutRunning(t *testing.T) {
	descriptor, err := os.Open("/dev/null")
	if err != nil {
		t.Fatal(err)
	}
	dependencies := validFakeCommandDependencies()
	logical := sandbox.Plan{Executable: "/usr/bin/bwrap", Mounts: []sandbox.MountExplanation{{Operation: sandbox.MountBaseHostReadOnly}}}
	complete := sandbox.Plan{Executable: "/usr/bin/bwrap", Args: []string{"--complete"}, ExtraFiles: []*os.File{descriptor}, Mounts: logical.Mounts, Warnings: []string{"missing"}}
	dependencies.buildPlan = func(string, string, string, policy.EffectivePolicy) (sandbox.Plan, error) { return logical, nil }
	dependencies.buildBubblewrap = func(sandbox.Plan, string, string, []string, []sandbox.GitTarget) (sandbox.Plan, error) {
		return complete, nil
	}
	runnerCalls := 0
	dependencies.runPlan = func(sandbox.Plan) error { runnerCalls++; return nil }
	writerError := errors.New("writer failed")
	err = runCodex(nil, failingWriter{err: writerError}, dependencies)
	if !errors.Is(err, writerError) || commandExitCode(err) != 4 || runnerCalls != 0 {
		t.Fatalf("error = %v, exit = %d, runner calls = %d", err, commandExitCode(err), runnerCalls)
	}
	if _, statErr := descriptor.Stat(); !errors.Is(statErr, os.ErrClosed) {
		t.Fatalf("descriptor Stat error = %v, want closed", statErr)
	}
}

type failingWriter struct{ err error }

func (writer failingWriter) Write([]byte) (int, error) { return 0, writer.err }

func TestCodexCommandPlanAndRunnerFailuresDoNotFallback(t *testing.T) {
	t.Run("plan build", func(t *testing.T) {
		dependencies := validFakeCommandDependencies()
		buildCalls := 0
		runnerCalls := 0
		dependencies.buildPlan = func(string, string, string, policy.EffectivePolicy) (sandbox.Plan, error) {
			buildCalls++
			return sandbox.Plan{}, errors.New("plan rejected")
		}
		dependencies.buildBubblewrap = func(sandbox.Plan, string, string, []string, []sandbox.GitTarget) (sandbox.Plan, error) {
			buildCalls++
			return sandbox.Plan{}, nil
		}
		dependencies.runPlan = func(sandbox.Plan) error { runnerCalls++; return nil }
		var stderr bytes.Buffer
		exitCode := runWithDependencies([]string{"codex"}, io.Discard, &stderr, dependencies)
		if exitCode != 4 || buildCalls != 1 || runnerCalls != 0 || stderr.String() != "blind: plan rejected\n" {
			t.Fatalf("exit = %d, builds = %d, runners = %d, stderr = %q", exitCode, buildCalls, runnerCalls, stderr.String())
		}
	})
	t.Run("runner", func(t *testing.T) {
		descriptor, err := os.Open("/dev/null")
		if err != nil {
			t.Fatal(err)
		}
		dependencies := validFakeCommandDependencies()
		logical := sandbox.Plan{Executable: "/usr/bin/bwrap", Mounts: []sandbox.MountExplanation{{Operation: sandbox.MountBaseHostReadOnly}}}
		complete := sandbox.Plan{Executable: "/usr/bin/bwrap", Args: []string{"--complete"}, ExtraFiles: []*os.File{descriptor}, Mounts: logical.Mounts}
		dependencies.buildPlan = func(string, string, string, policy.EffectivePolicy) (sandbox.Plan, error) { return logical, nil }
		dependencies.buildBubblewrap = func(sandbox.Plan, string, string, []string, []sandbox.GitTarget) (sandbox.Plan, error) {
			return complete, nil
		}
		runnerCalls := 0
		dependencies.runPlan = func(sandbox.Plan) error { runnerCalls++; return errors.New("exec failed") }
		var stderr bytes.Buffer
		exitCode := runWithDependencies([]string{"codex"}, io.Discard, &stderr, dependencies)
		if exitCode != 4 || runnerCalls != 1 || stderr.String() != "blind: exec failed\n" {
			t.Fatalf("exit = %d, runners = %d, stderr = %q", exitCode, runnerCalls, stderr.String())
		}
		if _, err := descriptor.Stat(); !errors.Is(err, os.ErrClosed) {
			t.Fatalf("descriptor Stat error = %v, want closed", err)
		}
	})
}

func TestVersionReportsBuildGoAndPolicyVersions(t *testing.T) {
	var stdout bytes.Buffer
	var stderr bytes.Buffer

	exitCode := run([]string{"version"}, &stdout, &stderr)

	if exitCode != 0 {
		t.Fatalf("exit code = %d, want 0", exitCode)
	}
	expected := fmt.Sprintf("blind %s (%s, policy version %d)\n", binaryVersion(), runtime.Version(), policy.CurrentVersion)
	if stdout.String() != expected {
		t.Fatalf("stdout = %q, want %q", stdout.String(), expected)
	}
	if stderr.String() != "" {
		t.Fatalf("stderr = %q, want empty", stderr.String())
	}
}

func TestDemoForwardsAgentOptionToDemoRunner(t *testing.T) {
	var gotArgs []string
	dependencies := commandDependencies{stdin: strings.NewReader("input")}
	dependencies.runDemo = func(args []string, stdin io.Reader, stdout, stderr io.Writer) error {
		gotArgs = append([]string(nil), args...)
		if stdin != dependencies.stdin {
			t.Fatal("demo stdin was not forwarded")
		}
		fmt.Fprintln(stdout, "demo complete")
		return nil
	}
	var stdout, stderr bytes.Buffer
	exitCode := runWithDependencies([]string{"demo", "--claude"}, &stdout, &stderr, dependencies)
	if exitCode != 0 || !reflect.DeepEqual(gotArgs, []string{"--claude"}) || stdout.String() != "demo complete\n" || stderr.String() != "" {
		t.Fatalf("exit = %d, args = %q, stdout = %q, stderr = %q", exitCode, gotArgs, stdout.String(), stderr.String())
	}
}

func TestExplainCompilesCompletePlanWithoutInvokingDependencies(t *testing.T) {
	dependencies := inspectionCommandDependencies(t)
	build := dependencies.buildBubblewrap
	dependencies.buildBubblewrap = func(plan sandbox.Plan, codex, cwd string, args []string, git []sandbox.GitTarget) (sandbox.Plan, error) {
		complete, err := build(plan, codex, cwd, args, git)
		complete.Warnings = []string{"first warning", "second warning"}
		return complete, err
	}
	var stdout bytes.Buffer
	var stderr bytes.Buffer
	exitCode := runWithDependencies([]string{"explain"}, &stdout, &stderr, dependencies)
	if exitCode != 0 {
		t.Fatalf("exit = %d, stderr = %q", exitCode, stderr.String())
	}
	const want = `Policy: /workspace/project/.blindfold.toml
Project: /workspace/project
Rules:
  invalid requested=secret absolute=/workspace/project/secret canonical=/workspace/project/secret access=deny type=invalid optional=false
Host controls:
Mounts:
  enforced operation=base-host-read-only target=/ origin=system
  enforced operation=deny-file target=/workspace/project/secret origin=explicit
Network: retained (host network namespace is shared).
Git: Git metadata is inside the project or absent; ordinary Git remains available.
Limitations: filesystem paths created after startup are not dynamically protected; environment values, kernel attacks, remote services, and hard-link aliases to files beneath denied directories are outside the guarantee.
`
	const wantWarnings = "blind: warning: first warning\nblind: warning: second warning\n"
	if stdout.String() != want || stderr.String() != wantWarnings {
		t.Fatalf("stdout = %q, stderr = %q", stdout.String(), stderr.String())
	}
}

func TestDryRunUsesCompiledArgvAndShellEscapesOnlyForOutput(t *testing.T) {
	dependencies := inspectionCommandDependencies(t)
	var compiledArgs []string
	dependencies.buildBubblewrap = func(_ sandbox.Plan, _ string, _ string, args []string, _ []sandbox.GitTarget) (sandbox.Plan, error) {
		compiledArgs = append([]string(nil), args...)
		return sandbox.Plan{Executable: "/usr/bin/bwrap", Args: []string{"--", "/usr/bin/codex", args[0]}, Mounts: []sandbox.MountExplanation{{Operation: sandbox.MountBaseHostReadOnly, TargetPath: "/"}}}, nil
	}
	var stdout bytes.Buffer
	var stderr bytes.Buffer
	exitCode := runWithDependencies([]string{"dry-run", "two words"}, &stdout, &stderr, dependencies)
	if exitCode != 0 || !reflect.DeepEqual(compiledArgs, []string{"two words"}) {
		t.Fatalf("exit = %d, compiled argv = %#v, stderr = %q", exitCode, compiledArgs, stderr.String())
	}
	if !strings.Contains(stdout.String(), "/usr/bin/bwrap -- /usr/bin/codex '<redacted-agent-argument>'") || strings.Contains(stdout.String(), "two words") {
		t.Fatalf("stdout = %q", stdout.String())
	}
}

func TestDryRunAcceptsOptionalCodexGrammarMarkerWithoutMutatingArguments(t *testing.T) {
	for _, command := range [][]string{{"dry-run", "exec", "prompt"}, {"dry-run", "codex", "exec", "prompt"}} {
		command := append([]string(nil), command...)
		original := append([]string(nil), command...)
		dependencies := inspectionCommandDependencies(t)
		var validatedArgs []string
		dependencies.validateArgs = func(args []string, _, _ string) ([]string, error) {
			validatedArgs = append([]string(nil), args...)
			return append([]string(nil), args...), nil
		}
		dependencies.buildBubblewrap = func(_ sandbox.Plan, _, _ string, args []string, _ []sandbox.GitTarget) (sandbox.Plan, error) {
			return sandbox.Plan{Executable: "/usr/bin/bwrap", Args: append([]string{"--", "/usr/bin/codex"}, args...)}, nil
		}
		var stdout bytes.Buffer
		var stderr bytes.Buffer
		if exitCode := runWithDependencies(command, &stdout, &stderr, dependencies); exitCode != 0 {
			t.Fatalf("command %q exit = %d, stderr = %q", command, exitCode, stderr.String())
		}
		if !reflect.DeepEqual(validatedArgs, []string{"exec", "prompt"}) {
			t.Fatalf("command %q validated argv = %#v", command, validatedArgs)
		}
		if !reflect.DeepEqual(command, original) {
			t.Fatalf("command mutated: got %#v, want %#v", command, original)
		}
	}
}

func TestExplainWarningWriteFailureClosesDescriptorsWithoutRunning(t *testing.T) {
	descriptor, err := os.Open("/dev/null")
	if err != nil {
		t.Fatal(err)
	}
	dependencies := inspectionCommandDependencies(t)
	dependencies.buildBubblewrap = func(sandbox.Plan, string, string, []string, []sandbox.GitTarget) (sandbox.Plan, error) {
		return sandbox.Plan{Executable: "/usr/bin/bwrap", ExtraFiles: []*os.File{descriptor}, Warnings: []string{"optional missing"}}, nil
	}
	exitCode := runWithDependencies([]string{"explain"}, io.Discard, failingWriter{err: errors.New("stderr failed")}, dependencies)
	if exitCode != 4 {
		t.Fatalf("exit = %d, want 4", exitCode)
	}
	if _, err := descriptor.Stat(); !errors.Is(err, os.ErrClosed) {
		t.Fatalf("descriptor Stat error = %v, want closed", err)
	}
}

func TestExplainWarningAndDescriptorCloseFailuresAreJoined(t *testing.T) {
	descriptor, err := os.Open("/dev/null")
	if err != nil {
		t.Fatal(err)
	}
	if err := descriptor.Close(); err != nil {
		t.Fatal(err)
	}
	dependencies := inspectionCommandDependencies(t)
	dependencies.buildBubblewrap = func(sandbox.Plan, string, string, []string, []sandbox.GitTarget) (sandbox.Plan, error) {
		return sandbox.Plan{Executable: "/usr/bin/bwrap", ExtraFiles: []*os.File{descriptor}, Warnings: []string{"optional missing"}}, nil
	}
	writerError := errors.New("warning writer failed")
	err = runInspection(nil, false, io.Discard, failingWriter{err: writerError}, dependencies)
	if commandExitCode(err) != 4 || !errors.Is(err, writerError) || !errors.Is(err, os.ErrClosed) {
		t.Fatalf("error = %v, exit = %d", err, commandExitCode(err))
	}
	if !strings.Contains(err.Error(), "write warning") || !strings.Contains(err.Error(), "close plan descriptor") {
		t.Fatalf("joined error lacks operation context: %v", err)
	}
}

func TestDryRunRenderFailureClosesDescriptorsAndReportsError(t *testing.T) {
	descriptor, err := os.Open("/dev/null")
	if err != nil {
		t.Fatal(err)
	}
	dependencies := inspectionCommandDependencies(t)
	dependencies.buildBubblewrap = func(sandbox.Plan, string, string, []string, []sandbox.GitTarget) (sandbox.Plan, error) {
		return sandbox.Plan{Executable: "/usr/bin/bwrap", ExtraFiles: []*os.File{descriptor}}, nil
	}
	var stderr bytes.Buffer
	exitCode := runWithDependencies([]string{"dry-run"}, failingWriter{err: errors.New("stdout failed")}, &stderr, dependencies)
	if exitCode != 4 || stderr.String() != "blind: render explanation: stdout failed\n" {
		t.Fatalf("exit = %d, stderr = %q", exitCode, stderr.String())
	}
	if _, err := descriptor.Stat(); !errors.Is(err, os.ErrClosed) {
		t.Fatalf("descriptor Stat error = %v, want closed", err)
	}
}

func TestExplainDescriptorCloseFailureIsReported(t *testing.T) {
	descriptor, err := os.Open("/dev/null")
	if err != nil {
		t.Fatal(err)
	}
	if err := descriptor.Close(); err != nil {
		t.Fatal(err)
	}
	dependencies := inspectionCommandDependencies(t)
	dependencies.buildBubblewrap = func(sandbox.Plan, string, string, []string, []sandbox.GitTarget) (sandbox.Plan, error) {
		return sandbox.Plan{Executable: "/usr/bin/bwrap", ExtraFiles: []*os.File{descriptor}}, nil
	}
	var stderr bytes.Buffer
	exitCode := runWithDependencies([]string{"explain"}, io.Discard, &stderr, dependencies)
	if exitCode != 4 || !strings.Contains(stderr.String(), "blind: close plan descriptor:") {
		t.Fatalf("exit = %d, stderr = %q", exitCode, stderr.String())
	}
}

func TestExplainInvalidPolicyDoesNotCompileOrLaunch(t *testing.T) {
	dependencies := inspectionCommandDependencies(t)
	dependencies.validatePolicy = func([]policy.ResolvedPathRule, string, string, []string) (policy.EffectivePolicy, error) {
		return policy.EffectivePolicy{}, errors.New("invalid rule")
	}
	dependencies.buildPlan = func(string, string, string, policy.EffectivePolicy) (sandbox.Plan, error) {
		t.Fatal("compiled invalid policy")
		return sandbox.Plan{}, nil
	}
	var stderr bytes.Buffer
	exitCode := runWithDependencies([]string{"explain"}, io.Discard, &stderr, dependencies)
	if exitCode != 2 || stderr.String() != "blind: invalid rule\n" {
		t.Fatalf("exit = %d, stderr = %q", exitCode, stderr.String())
	}
}

func inspectionCommandDependencies(t *testing.T) commandDependencies {
	t.Helper()
	dependencies := validFakeCommandDependencies()
	dependencies.inspectPreflight = func() (sandbox.PreflightResult, error) {
		return sandbox.PreflightResult{BubblewrapExecutable: "/usr/bin/bwrap", AgentExecutable: "/usr/bin/codex", AgentState: "/home/test/.codex"}, nil
	}
	dependencies.checkPreflight = func() (sandbox.PreflightResult, error) {
		t.Fatal("inspection invoked executable preflight")
		return sandbox.PreflightResult{}, nil
	}
	dependencies.buildPlan = func(string, string, string, policy.EffectivePolicy) (sandbox.Plan, error) {
		return sandbox.Plan{Executable: "/usr/bin/bwrap", Mounts: []sandbox.MountExplanation{{Operation: sandbox.MountBaseHostReadOnly, TargetPath: "/"}}}, nil
	}
	dependencies.buildBubblewrap = func(_ sandbox.Plan, _ string, _ string, args []string, _ []sandbox.GitTarget) (sandbox.Plan, error) {
		return sandbox.Plan{Executable: "/usr/bin/bwrap", Args: append([]string{"--", "/usr/bin/codex"}, args...), Mounts: []sandbox.MountExplanation{{Operation: sandbox.MountBaseHostReadOnly, TargetPath: "/"}, {Operation: sandbox.MountDenyFile, TargetPath: "/workspace/project/secret", RuleOrigin: policy.RuleOriginExplicit}}}, nil
	}
	dependencies.runPlan = func(sandbox.Plan) error {
		t.Fatal("inspection invoked runner")
		return nil
	}
	return dependencies
}

func TestUnknownCommandIsAUsageError(t *testing.T) {
	var stdout bytes.Buffer
	var stderr bytes.Buffer

	exitCode := run([]string{"launch"}, &stdout, &stderr)

	if exitCode != 2 {
		t.Fatalf("exit code = %d, want 2", exitCode)
	}
	if stdout.String() != "" {
		t.Fatalf("stdout = %q, want empty", stdout.String())
	}
	const expected = `blind: unknown command "launch"
Usage:
  blind init [project]
  blind demo [--codex|--claude|--opencode]
  blind codex [arguments...]
  blind claude [arguments...]
  blind opencode [arguments...]
  blind explain [agent]
  blind dry-run [agent] [arguments...]
  blind version

Blindfold runs coding agents with repository-selected paths made inaccessible.
`
	if stderr.String() != expected {
		t.Fatalf("stderr = %q, want %q", stderr.String(), expected)
	}
}
