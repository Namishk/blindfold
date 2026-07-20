package main

import (
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"strings"

	"blindfold/internal/explain"
	"blindfold/internal/initui"
	"blindfold/internal/policy"
	"blindfold/internal/sandbox"
)

var buildVersion = "dev"

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	return runWithDependencies(args, stdout, stderr, productionDependencies())
}

type commandDependencies struct {
	stdin            io.Reader
	initProject      func(string, io.Reader, io.Writer, io.Writer) error
	getwd            func() (string, error)
	evalSymlinks     func(string) (string, error)
	userHomeDir      func() (string, error)
	lookupEnv        policy.EnvironmentLookup
	findPolicy       func(string) (string, string, error)
	loadPolicy       func(string) (policy.Policy, error)
	resolvePath      func(policy.PathRule, string, string, policy.EnvironmentLookup) (policy.ResolvedPathRule, error)
	discoverControls func() ([]sandbox.ControlTarget, error)
	discoverGit      func(string, sandbox.GitMode) (sandbox.GitMetadata, error)
	validatePolicy   func([]policy.ResolvedPathRule, string, string, []string) (policy.EffectivePolicy, error)
	checkPreflight   func() (sandbox.PreflightResult, error)
	inspectPreflight func() (sandbox.PreflightResult, error)
	validateArgs     func([]string, string, string) ([]string, error)
	buildPlan        func(string, string, string, policy.EffectivePolicy) (sandbox.Plan, error)
	buildBubblewrap  func(sandbox.Plan, string, string, []string, []sandbox.GitTarget) (sandbox.Plan, error)
	checkAgent       func(sandbox.AgentRequirements) (sandbox.PreflightResult, error)
	inspectAgent     func(sandbox.AgentRequirements) (sandbox.PreflightResult, error)
	buildAgent       func(sandbox.Plan, string, string, []string, []string, []sandbox.GitTarget) (sandbox.Plan, error)
	runPlan          func(sandbox.Plan) error
	runDemo          func([]string, io.Reader, io.Writer, io.Writer) error
}

func productionDependencies() commandDependencies {
	return commandDependencies{
		stdin:            os.Stdin,
		initProject:      initui.Run,
		getwd:            os.Getwd,
		evalSymlinks:     filepath.EvalSymlinks,
		userHomeDir:      os.UserHomeDir,
		lookupEnv:        os.LookupEnv,
		findPolicy:       policy.Find,
		loadPolicy:       policy.Load,
		resolvePath:      policy.ResolvePath,
		discoverControls: sandbox.DiscoverHostControls,
		discoverGit:      sandbox.DiscoverGitMetadata,
		validatePolicy:   policy.Validate,
		checkPreflight:   sandbox.CheckPreflight,
		inspectPreflight: inspectPreflight,
		validateArgs:     sandbox.ValidateCodexArgs,
		buildPlan:        sandbox.BuildPlan,
		buildBubblewrap:  sandbox.BuildBubblewrapPlan,
		checkAgent:       sandbox.CheckAgentPreflight,
		inspectAgent:     inspectAgentPreflight,
		buildAgent:       sandbox.BuildAgentBubblewrapPlan,
		runPlan:          sandbox.Run,
		runDemo:          runDemo,
	}
}

func runWithDependencies(args []string, stdout, stderr io.Writer, dependencies commandDependencies) int {
	if len(args) == 0 {
		writeUsage(stderr)
		return 2
	}

	switch args[0] {
	case "-h", "--help":
		if len(args) != 1 {
			fmt.Fprintf(stderr, "blind: %s does not accept arguments\n", args[0])
			return 2
		}
		writeUsage(stdout)
		return 0
	case "help":
		if len(args) == 1 {
			writeUsage(stdout)
			return 0
		}
		if len(args) != 2 || !writeCommandUsage(stdout, args[1]) {
			fmt.Fprintln(stderr, "blind: help accepts one command: init, demo, codex, claude, opencode, explain, dry-run, or version")
			return 2
		}
		return 0
	case "version":
		if isHelpRequest(args[1:]) {
			writeCommandUsage(stdout, "version")
			return 0
		}
		if len(args) != 1 {
			fmt.Fprintln(stderr, "blind: version does not accept arguments")
			return 2
		}

		fmt.Fprintf(stdout, "blind %s (%s, policy version %d)\n", binaryVersion(), runtime.Version(), policy.CurrentVersion)
		return 0
	case "demo":
		if isHelpRequest(args[1:]) {
			writeCommandUsage(stdout, "demo")
			return 0
		}
		if err := dependencies.runDemo(args[1:], dependencies.stdin, stdout, stderr); err != nil {
			fmt.Fprintf(stderr, "blind: %v\n", err)
			return commandExitCode(err)
		}
		return 0
	case "__demo-verify":
		if err := verifyDemoSandbox(stdout); err != nil {
			fmt.Fprintf(stderr, "blind demo: FAIL %v\n", err)
			return 1
		}
		return 0
	case "codex", "claude", "opencode":
		if isHelpRequest(args[1:]) {
			writeCommandUsage(stdout, args[0])
			return 0
		}
		if err := runNamedAgent(args[0], args[1:], stderr, dependencies); err != nil {
			fmt.Fprintf(stderr, "blind: %v\n", err)
			return commandExitCode(err)
		}
		return 0
	case "init":
		if isHelpRequest(args[1:]) {
			writeCommandUsage(stdout, "init")
			return 0
		}
		if len(args) > 2 {
			fmt.Fprintln(stderr, "blind: init accepts at most one project argument")
			return 2
		}
		project := "."
		if len(args) == 2 {
			project = args[1]
		}
		if err := dependencies.initProject(project, dependencies.stdin, stdout, stderr); err != nil {
			if errors.Is(err, initui.ErrCancelled) {
				return 0
			}
			fmt.Fprintf(stderr, "blind: %v\n", err)
			if errors.Is(err, exec.ErrNotFound) {
				return 3
			}
			return 4
		}
		return 0
	case "explain":
		if isHelpRequest(args[1:]) {
			writeCommandUsage(stdout, "explain")
			return 0
		}
		if len(args) > 2 || (len(args) == 2 && !isAgentName(args[1])) {
			fmt.Fprintln(stderr, "blind: explain accepts one optional agent: codex, claude, or opencode")
			return 2
		}
		agentName := "codex"
		if len(args) == 2 {
			agentName = args[1]
		}
		if err := runInspection(nil, false, stdout, stderr, dependenciesForAgent(agentName, dependencies, true)); err != nil {
			fmt.Fprintf(stderr, "blind: %v\n", err)
			return commandExitCode(err)
		}
		return 0
	case "dry-run":
		if isHelpRequest(args[1:]) {
			writeCommandUsage(stdout, "dry-run")
			return 0
		}
		agentName, agentArgs := dryRunAgentArgs(args[1:])
		if err := runInspection(agentArgs, true, stdout, stderr, dependenciesForAgent(agentName, dependencies, true)); err != nil {
			fmt.Fprintf(stderr, "blind: %v\n", err)
			return commandExitCode(err)
		}
		return 0
	default:
		fmt.Fprintf(stderr, "blind: unknown command %q\n", args[0])
		writeUsage(stderr)
		return 2
	}
}

type agentProfile struct {
	requirements sandbox.AgentRequirements
	launchArgs   []string
	validateArgs func([]string, string, string) ([]string, error)
}

func profileForAgent(name string) agentProfile {
	switch name {
	case "claude":
		return agentProfile{
			requirements: sandbox.AgentRequirements{Executable: "claude", DisplayName: "Claude Code", StateEnvironment: "CLAUDE_CONFIG_DIR", DefaultStateDirectory: ".claude"},
			launchArgs:   []string{"--dangerously-skip-permissions"},
			validateArgs: sandbox.ValidateClaudeArgs,
		}
	case "opencode":
		return agentProfile{
			requirements: sandbox.AgentRequirements{Executable: "opencode", DisplayName: "OpenCode", StateEnvironment: "XDG_DATA_HOME", StateEnvironmentSuffix: "opencode", DefaultStateDirectory: ".local/share/opencode"},
			validateArgs: sandbox.ValidateOpenCodeArgs,
		}
	default:
		return agentProfile{
			requirements: sandbox.AgentRequirements{Executable: "codex", DisplayName: "Codex", StateEnvironment: "CODEX_HOME", DefaultStateDirectory: ".codex"},
			launchArgs:   []string{"--dangerously-bypass-approvals-and-sandbox"},
			validateArgs: sandbox.ValidateCodexArgs,
		}
	}
}

func runNamedAgent(name string, args []string, stderr io.Writer, dependencies commandDependencies) error {
	return runCodex(args, stderr, dependenciesForAgent(name, dependencies, false))
}

func dependenciesForAgent(name string, dependencies commandDependencies, inspect bool) commandDependencies {
	if name == "codex" {
		return dependencies
	}
	profile := profileForAgent(name)
	agentDependencies := dependencies
	if inspect {
		agentDependencies.inspectPreflight = func() (sandbox.PreflightResult, error) {
			return dependencies.inspectAgent(profile.requirements)
		}
	} else {
		agentDependencies.checkPreflight = func() (sandbox.PreflightResult, error) {
			return dependencies.checkAgent(profile.requirements)
		}
	}
	agentDependencies.validateArgs = profile.validateArgs
	agentDependencies.buildBubblewrap = func(logical sandbox.Plan, executable, workingDirectory string, agentArgs []string, gitTargets []sandbox.GitTarget) (sandbox.Plan, error) {
		return dependencies.buildAgent(logical, executable, workingDirectory, profile.launchArgs, agentArgs, gitTargets)
	}
	return agentDependencies
}

func dryRunCodexArgs(args []string) []string {
	normalized := append([]string(nil), args...)
	if len(normalized) > 0 && normalized[0] == "codex" {
		return normalized[1:]
	}
	return normalized
}

func dryRunAgentArgs(args []string) (string, []string) {
	if len(args) > 0 && isAgentName(args[0]) {
		return args[0], append([]string(nil), args[1:]...)
	}
	return "codex", append([]string(nil), args...)
}

func isAgentName(name string) bool {
	return name == "codex" || name == "claude" || name == "opencode"
}

func isHelpRequest(args []string) bool {
	return len(args) == 1 && (args[0] == "-h" || args[0] == "--help")
}

func binaryVersion() string {
	if buildVersion != "dev" {
		return strings.TrimPrefix(buildVersion, "v")
	}
	info, ok := debug.ReadBuildInfo()
	if !ok || info.Main.Version == "" || info.Main.Version == "(devel)" {
		return buildVersion
	}
	return strings.TrimPrefix(info.Main.Version, "v")
}

type commandError struct {
	exitCode int
	err      error
}

func (err commandError) Error() string { return err.err.Error() }
func (err commandError) Unwrap() error { return err.err }

func commandExitCode(err error) int {
	var categorized commandError
	if errors.As(err, &categorized) {
		return categorized.exitCode
	}
	return 4
}

func runCodex(args []string, stderr io.Writer, dependencies commandDependencies) error {
	compiled, err := compileCodexPlan(args, dependencies, dependencies.checkPreflight)
	if err != nil {
		return err
	}
	for _, warning := range compiled.plan.Warnings {
		if _, err := fmt.Fprintf(stderr, "blind: warning: %s\n", warning); err != nil {
			return launchError(closePlanDescriptors(compiled.plan, fmt.Errorf("write warning: %w", err)))
		}
	}
	if err := dependencies.runPlan(compiled.plan); err != nil {
		return launchError(closePlanDescriptors(compiled.plan, err))
	}
	return launchError(closePlanDescriptors(compiled.plan, fmt.Errorf("run Bubblewrap plan: runner returned without replacing the process")))
}

type compiledPlan struct {
	plan        sandbox.Plan
	policyPath  string
	projectRoot string
	resolved    []policy.ResolvedPathRule
	effective   []policy.EffectiveRule
	controls    []sandbox.ControlTarget
	git         sandbox.GitMetadata
}

func compileCodexPlan(args []string, dependencies commandDependencies, preflight func() (sandbox.PreflightResult, error)) (compiledPlan, error) {
	workingDirectory, err := dependencies.getwd()
	if err != nil {
		return compiledPlan{}, usageError(fmt.Errorf("find current working directory: %w", err))
	}
	workingDirectory, err = canonicalDirectory(workingDirectory, dependencies.evalSymlinks)
	if err != nil {
		return compiledPlan{}, usageError(fmt.Errorf("resolve current working directory: %w", err))
	}
	policyPath, projectRoot, err := dependencies.findPolicy(workingDirectory)
	if err != nil {
		return compiledPlan{}, usageError(err)
	}
	projectRoot, err = canonicalDirectory(projectRoot, dependencies.evalSymlinks)
	if err != nil {
		return compiledPlan{}, usageError(fmt.Errorf("resolve project root: %w", err))
	}
	canonicalPolicyPath, err := dependencies.evalSymlinks(policyPath)
	if err != nil {
		return compiledPlan{}, usageError(fmt.Errorf("resolve policy %s: %w", policyPath, err))
	}
	if canonicalPolicyPath != policyPath {
		return compiledPlan{}, usageError(fmt.Errorf("resolve policy %s: path is not canonical; resolved to %s", policyPath, canonicalPolicyPath))
	}
	loaded, err := dependencies.loadPolicy(policyPath)
	if err != nil {
		return compiledPlan{}, usageError(err)
	}
	homeDirectory, err := dependencies.userHomeDir()
	if err != nil {
		return compiledPlan{}, usageError(fmt.Errorf("resolve policy paths: find user home: %w", err))
	}
	resolved := make([]policy.ResolvedPathRule, 0, len(loaded.Paths))
	for index, rule := range loaded.Paths {
		resolvedRule, resolveErr := dependencies.resolvePath(rule, projectRoot, homeDirectory, dependencies.lookupEnv)
		if resolveErr != nil {
			return compiledPlan{}, usageError(fmt.Errorf("resolve policy rule %d: %w", index+1, resolveErr))
		}
		resolved = append(resolved, resolvedRule)
	}
	if loaded.Settings.GitHistory == policy.GitHistoryHidden {
		gitRule := policy.PathRule{Path: ".git", Access: policy.AccessDeny, Optional: true, Reason: "Git history hidden by policy setting"}
		resolvedGit, resolveErr := dependencies.resolvePath(gitRule, projectRoot, homeDirectory, dependencies.lookupEnv)
		if resolveErr != nil {
			return compiledPlan{}, usageError(fmt.Errorf("resolve hidden Git history: %w", resolveErr))
		}
		shouldAppend := true
		for _, rule := range resolved {
			if rule.AbsolutePath == resolvedGit.AbsolutePath && rule.Rule.Access == policy.AccessDeny {
				shouldAppend = false
				break
			}
		}
		if shouldAppend {
			resolved = append(resolved, resolvedGit)
		}
	}
	controls, err := dependencies.discoverControls()
	if err != nil {
		return compiledPlan{}, usageError(err)
	}
	gitMode := resolvedGitMode(resolved, filepath.Join(projectRoot, ".git"))
	gitMetadata, err := dependencies.discoverGit(projectRoot, gitMode)
	if err != nil {
		return compiledPlan{}, usageError(err)
	}
	implicitDenies := sandbox.ImplicitControlDenyPaths(controls)
	for _, target := range gitMetadata.ExternalTargets {
		if target.Disposition == sandbox.GitTargetDispositionDeny {
			implicitDenies = append(implicitDenies, target.Path)
		}
	}
	effective, err := dependencies.validatePolicy(resolved, projectRoot, policyPath, implicitDenies)
	if err != nil {
		return compiledPlan{}, usageError(err)
	}
	preflightResult, err := preflight()
	if err != nil {
		return compiledPlan{}, dependencyError(err)
	}
	validatedArgs, err := dependencies.validateArgs(args, workingDirectory, projectRoot)
	if err != nil {
		return compiledPlan{}, usageError(err)
	}
	logical, err := dependencies.buildPlan(preflightResult.BubblewrapExecutable, projectRoot, preflightResult.AgentState, effective)
	if err != nil {
		return compiledPlan{}, launchError(err)
	}
	if loaded.Settings.Network == policy.NetworkIsolated {
		logical.Network = sandbox.NetworkIsolated
	}
	writableGit := make([]sandbox.GitTarget, 0, len(gitMetadata.ExternalTargets))
	for _, target := range gitMetadata.ExternalTargets {
		if target.Disposition == sandbox.GitTargetDispositionWritable {
			writableGit = append(writableGit, target)
		}
	}
	complete, err := dependencies.buildBubblewrap(logical, preflightResult.AgentExecutable, workingDirectory, validatedArgs, writableGit)
	if err != nil {
		return compiledPlan{}, launchError(closePlanDescriptors(complete, err))
	}
	return compiledPlan{plan: complete, policyPath: policyPath, projectRoot: projectRoot, resolved: resolved, effective: effective.Rules(), controls: controls, git: gitMetadata}, nil
}

func runInspection(args []string, dryRun bool, stdout, stderr io.Writer, dependencies commandDependencies) error {
	compiled, err := compileCodexPlan(args, dependencies, dependencies.inspectPreflight)
	if err != nil {
		return err
	}
	for _, warning := range compiled.plan.Warnings {
		if _, err := fmt.Fprintf(stderr, "blind: warning: %s\n", warning); err != nil {
			return launchError(closePlanDescriptors(compiled.plan, fmt.Errorf("write warning: %w", err)))
		}
	}
	report := explain.Report{PolicyPath: compiled.policyPath, ProjectRoot: compiled.projectRoot, Requested: compiled.resolved, Effective: compiled.effective, Controls: compiled.controls, Plan: compiled.plan, Git: compiled.git}
	if dryRun {
		err = explain.RenderDryRun(stdout, report)
	} else {
		err = explain.Render(stdout, report)
	}
	if err != nil {
		return launchError(closePlanDescriptors(compiled.plan, err))
	}
	if err := closePlanDescriptors(compiled.plan, nil); err != nil {
		return launchError(err)
	}
	return nil
}

func inspectPreflight() (sandbox.PreflightResult, error) {
	return inspectAgentPreflight(profileForAgent("codex").requirements)
}

func inspectAgentPreflight(requirements sandbox.AgentRequirements) (sandbox.PreflightResult, error) {
	bubblewrap, err := inspectExecutable("bwrap", "Bubblewrap")
	if err != nil {
		return sandbox.PreflightResult{}, err
	}
	agentExecutable, err := inspectExecutable(requirements.Executable, requirements.DisplayName)
	if err != nil {
		return sandbox.PreflightResult{}, err
	}
	agentState, isSet := os.LookupEnv(requirements.StateEnvironment)
	if isSet && agentState != "" && requirements.StateEnvironmentSuffix != "" {
		agentState = filepath.Join(agentState, requirements.StateEnvironmentSuffix)
	}
	if !isSet || agentState == "" {
		home, homeErr := os.UserHomeDir()
		if homeErr != nil {
			return sandbox.PreflightResult{}, fmt.Errorf("find %s state: find user home: %w", requirements.DisplayName, homeErr)
		}
		agentState = filepath.Join(home, requirements.DefaultStateDirectory)
	}
	agentState, err = canonicalDirectory(agentState, filepath.EvalSymlinks)
	if err != nil {
		return sandbox.PreflightResult{}, fmt.Errorf("find %s state %s: %w", requirements.DisplayName, agentState, err)
	}
	info, err := os.Stat(agentState)
	if err != nil {
		return sandbox.PreflightResult{}, fmt.Errorf("find %s state %s: %w", requirements.DisplayName, agentState, err)
	}
	if !info.IsDir() {
		return sandbox.PreflightResult{}, fmt.Errorf("find %s state %s: not a directory", requirements.DisplayName, agentState)
	}
	return sandbox.PreflightResult{BubblewrapExecutable: bubblewrap, AgentExecutable: agentExecutable, AgentState: agentState}, nil
}

func inspectExecutable(name, displayName string) (string, error) {
	path, err := exec.LookPath(name)
	if err != nil {
		return "", fmt.Errorf("find %s executable: %w", displayName, err)
	}
	if !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return "", fmt.Errorf("find %s executable: resolved path %q must be absolute and clean", displayName, path)
	}
	canonical, err := filepath.EvalSymlinks(path)
	if err != nil {
		return "", fmt.Errorf("resolve %s executable %s: %w", displayName, path, err)
	}
	if !filepath.IsAbs(canonical) || filepath.Clean(canonical) != canonical {
		return "", fmt.Errorf("resolve %s executable: path %q must be absolute and clean", displayName, canonical)
	}
	return canonical, nil
}

func canonicalDirectory(path string, evalSymlinks func(string) (string, error)) (string, error) {
	if path == "" || !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return "", fmt.Errorf("path %q must be a clean absolute path", path)
	}
	canonical, err := evalSymlinks(path)
	if err != nil {
		return "", err
	}
	if canonical == "" || !filepath.IsAbs(canonical) || filepath.Clean(canonical) != canonical {
		return "", fmt.Errorf("canonical path %q must be a clean absolute path", canonical)
	}
	return canonical, nil
}

func resolvedGitMode(rules []policy.ResolvedPathRule, visibleGitPath string) sandbox.GitMode {
	for _, rule := range rules {
		if rule.AbsolutePath == visibleGitPath && rule.Rule.Access == policy.AccessDeny {
			return sandbox.GitModeDenied
		}
	}
	return sandbox.GitModeAllowed
}

func closePlanDescriptors(plan sandbox.Plan, cause error) error {
	errs := []error{cause}
	for _, file := range plan.ExtraFiles {
		if err := file.Close(); err != nil {
			errs = append(errs, fmt.Errorf("close plan descriptor: %w", err))
		}
	}
	return errors.Join(errs...)
}

func usageError(err error) error      { return commandError{exitCode: 2, err: err} }
func dependencyError(err error) error { return commandError{exitCode: 3, err: err} }
func launchError(err error) error     { return commandError{exitCode: 4, err: err} }

func writeUsage(output io.Writer) {
	fmt.Fprint(output, `Usage:
  blind init [project]
  blind demo [--codex|--claude|--opencode]
  blind codex [arguments...]
  blind claude [arguments...]
  blind opencode [arguments...]
  blind explain [agent]
  blind dry-run [agent] [arguments...]
  blind version

Blindfold runs coding agents with repository-selected paths made inaccessible.
`)
}

func writeCommandUsage(output io.Writer, command string) bool {
	usage := map[string]string{
		"init":     "Usage: blind init [project]\n\nCreate .blindfold.toml using the interactive path selector.\n",
		"demo":     "Usage: blind demo [--codex|--claude|--opencode]\n\nCreate a disposable project and verify filesystem, Git, and network restrictions.\n",
		"codex":    "Usage: blind codex [arguments...]\n\nRun Codex inside the Blindfold sandbox and forward all arguments unchanged.\n",
		"claude":   "Usage: blind claude [arguments...]\n\nRun Claude Code inside the Blindfold sandbox and forward all arguments unchanged.\n",
		"opencode": "Usage: blind opencode [arguments...]\n\nRun OpenCode inside the Blindfold sandbox and forward all arguments unchanged.\n",
		"explain":  "Usage: blind explain [agent]\n\nDescribe the resolved policy and sandbox plan without launching an agent. The agent defaults to codex.\n",
		"dry-run":  "Usage: blind dry-run [agent] [arguments...]\n\nRender the complete sandbox command without executing it. The agent defaults to codex.\n",
		"version":  "Usage: blind version\n\nPrint the Blindfold, Go, and supported policy versions.\n",
	}
	text, ok := usage[command]
	if ok {
		fmt.Fprint(output, text)
	}
	return ok
}
