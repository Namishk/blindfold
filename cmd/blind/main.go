package main

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"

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
	validateArgs     func([]string, string, string) ([]string, error)
	buildPlan        func(string, string, string, policy.EffectivePolicy) (sandbox.Plan, error)
	buildBubblewrap  func(sandbox.Plan, string, string, []string, []sandbox.GitTarget) (sandbox.Plan, error)
	runPlan          func(sandbox.Plan) error
}

func productionDependencies() commandDependencies {
	return commandDependencies{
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
		validateArgs:     sandbox.ValidateCodexArgs,
		buildPlan:        sandbox.BuildPlan,
		buildBubblewrap:  sandbox.BuildBubblewrapPlan,
		runPlan:          sandbox.Run,
	}
}

func runWithDependencies(args []string, stdout, stderr io.Writer, dependencies commandDependencies) int {
	if len(args) == 0 {
		writeUsage(stderr)
		return 2
	}

	switch args[0] {
	case "help", "-h", "--help":
		writeUsage(stdout)
		return 0
	case "version":
		if len(args) != 1 {
			fmt.Fprintln(stderr, "blind: version does not accept arguments")
			return 2
		}

		fmt.Fprintf(stdout, "blind %s (%s, policy version %d)\n", buildVersion, runtime.Version(), policy.CurrentVersion)
		return 0
	case "codex":
		if err := runCodex(args[1:], stderr, dependencies); err != nil {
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
	workingDirectory, err := dependencies.getwd()
	if err != nil {
		return usageError(fmt.Errorf("find current working directory: %w", err))
	}
	workingDirectory, err = canonicalDirectory(workingDirectory, dependencies.evalSymlinks)
	if err != nil {
		return usageError(fmt.Errorf("resolve current working directory: %w", err))
	}
	policyPath, projectRoot, err := dependencies.findPolicy(workingDirectory)
	if err != nil {
		return usageError(err)
	}
	projectRoot, err = canonicalDirectory(projectRoot, dependencies.evalSymlinks)
	if err != nil {
		return usageError(fmt.Errorf("resolve project root: %w", err))
	}
	canonicalPolicyPath, err := dependencies.evalSymlinks(policyPath)
	if err != nil {
		return usageError(fmt.Errorf("resolve policy %s: %w", policyPath, err))
	}
	if canonicalPolicyPath != policyPath {
		return usageError(fmt.Errorf("resolve policy %s: path is not canonical; resolved to %s", policyPath, canonicalPolicyPath))
	}
	loaded, err := dependencies.loadPolicy(policyPath)
	if err != nil {
		return usageError(err)
	}
	homeDirectory, err := dependencies.userHomeDir()
	if err != nil {
		return usageError(fmt.Errorf("resolve policy paths: find user home: %w", err))
	}
	resolved := make([]policy.ResolvedPathRule, 0, len(loaded.Paths))
	for index, rule := range loaded.Paths {
		resolvedRule, resolveErr := dependencies.resolvePath(rule, projectRoot, homeDirectory, dependencies.lookupEnv)
		if resolveErr != nil {
			return usageError(fmt.Errorf("resolve policy rule %d: %w", index+1, resolveErr))
		}
		resolved = append(resolved, resolvedRule)
	}
	controls, err := dependencies.discoverControls()
	if err != nil {
		return usageError(err)
	}
	gitMode := resolvedGitMode(resolved, filepath.Join(projectRoot, ".git"))
	gitMetadata, err := dependencies.discoverGit(projectRoot, gitMode)
	if err != nil {
		return usageError(err)
	}
	implicitDenies := sandbox.ImplicitControlDenyPaths(controls)
	for _, target := range gitMetadata.ExternalTargets {
		if target.Disposition == sandbox.GitTargetDispositionDeny {
			implicitDenies = append(implicitDenies, target.Path)
		}
	}
	effective, err := dependencies.validatePolicy(resolved, projectRoot, policyPath, implicitDenies)
	if err != nil {
		return usageError(err)
	}
	preflight, err := dependencies.checkPreflight()
	if err != nil {
		return dependencyError(err)
	}
	validatedArgs, err := dependencies.validateArgs(args, workingDirectory, projectRoot)
	if err != nil {
		return usageError(err)
	}
	logical, err := dependencies.buildPlan(preflight.BubblewrapExecutable, projectRoot, preflight.CodexHome, effective)
	if err != nil {
		return launchError(err)
	}
	writableGit := make([]sandbox.GitTarget, 0, len(gitMetadata.ExternalTargets))
	for _, target := range gitMetadata.ExternalTargets {
		if target.Disposition == sandbox.GitTargetDispositionWritable {
			writableGit = append(writableGit, target)
		}
	}
	complete, err := dependencies.buildBubblewrap(logical, preflight.CodexExecutable, workingDirectory, validatedArgs, writableGit)
	if err != nil {
		return launchError(closePlanDescriptors(complete, err))
	}
	for _, warning := range complete.Warnings {
		if _, err := fmt.Fprintf(stderr, "blind: warning: %s\n", warning); err != nil {
			return launchError(closePlanDescriptors(complete, fmt.Errorf("write warning: %w", err)))
		}
	}
	if err := dependencies.runPlan(complete); err != nil {
		return launchError(closePlanDescriptors(complete, err))
	}
	return launchError(closePlanDescriptors(complete, fmt.Errorf("run Bubblewrap plan: runner returned without replacing the process")))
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
  blind codex [arguments...]
  blind explain
  blind dry-run [codex arguments...]
  blind version

Blindfold runs Codex with repository-selected paths made inaccessible.
`)
}
