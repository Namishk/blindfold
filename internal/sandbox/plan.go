// Package sandbox builds and executes Bubblewrap plans.
package sandbox

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"

	"blindfold/internal/policy"
)

type MountOperation string

const (
	MountBaseHostReadOnly         MountOperation = "base-host-read-only"
	MountProjectReadWrite         MountOperation = "project-read-write"
	MountCodexStateReadWrite      MountOperation = "codex-state-read-write"
	MountGitExternalReadWrite     MountOperation = "git-external-read-write"
	MountUserReadWrite            MountOperation = "user-read-write"
	MountPrivateProc              MountOperation = "private-proc"
	MountPrivateDev               MountOperation = "private-dev"
	MountPrivateTmp               MountOperation = "private-tmp"
	MountUserReadOnly             MountOperation = "user-read-only"
	MountGitExternalDenyFile      MountOperation = "git-external-deny-file"
	MountGitExternalDenyDirectory MountOperation = "git-external-deny-directory"
	MountDenyFile                 MountOperation = "deny-file"
	MountDenyDirectory            MountOperation = "deny-directory"
	MountForcedPolicyReadOnly     MountOperation = "forced-policy-read-only"
)

type MountExplanation struct {
	Operation  MountOperation
	SourcePath string
	TargetPath string
	RuleOrigin policy.RuleOrigin
	Reason     string
}

type denyFileOpener func(string, int, os.FileMode) (*os.File, error)

// BuildBubblewrapPlan compiles a validated logical plan into an argv and file
// descriptor set suitable for exec.Cmd.
func BuildBubblewrapPlan(logical Plan, codexExecutable, workingDirectory string, codexArgs []string, gitTargets []GitTarget) (Plan, error) {
	return buildBubblewrapPlan(logical, codexExecutable, workingDirectory, codexArgs, gitTargets, os.OpenFile)
}

func buildBubblewrapPlan(logical Plan, codexExecutable, workingDirectory string, codexArgs []string, gitTargets []GitTarget, open denyFileOpener) (Plan, error) {
	if err := validateCompilerInputs(logical, codexExecutable, workingDirectory); err != nil {
		return Plan{}, err
	}
	writableGit, deniedGit, err := validateGitTargets(gitTargets, logical.Mounts)
	if err != nil {
		return Plan{}, err
	}

	compiled := Plan{Executable: logical.Executable, Warnings: append([]string(nil), logical.Warnings...)}
	args := []string{"--unshare-all", "--share-net", "--die-with-parent", "--new-session", "--cap-drop", "ALL"}
	appendMount := func(mount MountExplanation, mountArgs ...string) {
		args = append(args, mountArgs...)
		compiled.Mounts = append(compiled.Mounts, mount)
	}
	appendMount(logical.Mounts[0], "--ro-bind", "/", "/")
	appendMount(logical.Mounts[1], "--bind", logical.Mounts[1].TargetPath, logical.Mounts[1].TargetPath)
	appendMount(logical.Mounts[2], "--bind", logical.Mounts[2].TargetPath, logical.Mounts[2].TargetPath)
	for _, target := range writableGit {
		appendMount(MountExplanation{Operation: MountGitExternalReadWrite, SourcePath: target.Path, TargetPath: target.Path}, "--bind", target.Path, target.Path)
	}
	index := 3
	for index < len(logical.Mounts) && logical.Mounts[index].Operation == MountUserReadWrite {
		mount := logical.Mounts[index]
		appendMount(mount, "--bind", mount.TargetPath, mount.TargetPath)
		index++
	}
	appendMount(MountExplanation{Operation: MountPrivateProc, TargetPath: "/proc"}, "--proc", "/proc")
	appendMount(MountExplanation{Operation: MountPrivateDev, TargetPath: "/dev"}, "--dev", "/dev")
	appendMount(MountExplanation{Operation: MountPrivateTmp, TargetPath: "/tmp"}, "--tmpfs", "/tmp")
	appendMount(MountExplanation{Operation: MountPrivateTmp, TargetPath: "/var/tmp"}, "--tmpfs", "/var/tmp")
	remaining := logical.Mounts[index : len(logical.Mounts)-1]

	cleanup := func(cause error) (Plan, error) {
		errs := []error{cause}
		for _, file := range compiled.ExtraFiles {
			if closeErr := file.Close(); closeErr != nil {
				errs = append(errs, fmt.Errorf("close deny descriptor: %w", closeErr))
			}
		}
		return Plan{}, errors.Join(errs...)
	}
	appendDeny := func(mount MountExplanation, isDirectory bool) error {
		if isDirectory {
			appendMount(mount, "--tmpfs", mount.TargetPath, "--chmod", "000", mount.TargetPath, "--remount-ro", mount.TargetPath)
			return nil
		}
		file, openErr := open("/dev/null", os.O_RDONLY, 0)
		if openErr != nil {
			return fmt.Errorf("open deny descriptor for %s: %w", mount.TargetPath, openErr)
		}
		compiled.ExtraFiles = append(compiled.ExtraFiles, file)
		childFD := strconv.Itoa(len(compiled.ExtraFiles) + 2)
		appendMount(mount, "--perms", "000", "--ro-bind-data", childFD, mount.TargetPath)
		return nil
	}
	for _, mount := range remaining {
		isControlDeny := (mount.Operation == MountDenyFile || mount.Operation == MountDenyDirectory) &&
			(mount.RuleOrigin == policy.RuleOriginImplicit || mount.RuleOrigin == policy.RuleOriginCoalesced)
		if !isControlDeny {
			continue
		}
		if err := appendDeny(mount, mount.Operation == MountDenyDirectory); err != nil {
			return cleanup(err)
		}
	}
	for _, mount := range remaining {
		if mount.Operation == MountUserReadOnly {
			appendMount(mount, "--ro-bind", mount.TargetPath, mount.TargetPath)
		}
	}
	for _, target := range deniedGit {
		operation := MountGitExternalDenyFile
		if target.isDirectory {
			operation = MountGitExternalDenyDirectory
		}
		if err := appendDeny(MountExplanation{Operation: operation, TargetPath: target.Path}, target.isDirectory); err != nil {
			return cleanup(err)
		}
	}
	for _, mount := range remaining {
		if mount.Operation == MountUserReadOnly {
			continue
		}
		if mount.RuleOrigin == policy.RuleOriginImplicit || mount.RuleOrigin == policy.RuleOriginCoalesced {
			continue
		}
		isDirectory := mount.Operation == MountDenyDirectory
		if mount.Operation != MountDenyFile && !isDirectory {
			return cleanup(fmt.Errorf("compile Bubblewrap plan: malformed deny mount at index %d", index))
		}
		if err := appendDeny(mount, isDirectory); err != nil {
			return cleanup(err)
		}
	}
	policyMount := logical.Mounts[len(logical.Mounts)-1]
	appendMount(policyMount, "--ro-bind", policyMount.TargetPath, policyMount.TargetPath)
	args = append(args, "--chdir", workingDirectory, "--", codexExecutable, "--dangerously-bypass-approvals-and-sandbox")
	args = append(args, codexArgs...)
	compiled.Args = args
	return compiled, nil
}

type checkedGitTarget struct {
	GitTarget
	isDirectory bool
}

func validateGitTargets(targets []GitTarget, mounts []MountExplanation) ([]checkedGitTarget, []checkedGitTarget, error) {
	byPath := make(map[string]checkedGitTarget, len(targets))
	logicalDeny := make(map[string]struct{})
	for _, mount := range mounts {
		if mount.Operation == MountDenyFile || mount.Operation == MountDenyDirectory {
			logicalDeny[mount.TargetPath] = struct{}{}
		}
	}
	for _, target := range targets {
		if err := validateAbsolutePath("external Git target", target.Path); err != nil {
			return nil, nil, err
		}
		if target.Disposition != GitTargetDispositionWritable && target.Disposition != GitTargetDispositionDeny {
			return nil, nil, fmt.Errorf("compile Bubblewrap plan: external Git target %s has unsupported disposition %q", target.Path, target.Disposition)
		}
		canonical, err := filepath.EvalSymlinks(target.Path)
		if err != nil {
			return nil, nil, fmt.Errorf("compile Bubblewrap plan: resolve external Git target %s: %w", target.Path, err)
		}
		if canonical != target.Path {
			return nil, nil, fmt.Errorf("compile Bubblewrap plan: external Git target %s is not canonical", target.Path)
		}
		info, err := os.Stat(target.Path)
		if err != nil {
			return nil, nil, fmt.Errorf("compile Bubblewrap plan: inspect external Git target %s: %w", target.Path, err)
		}
		checked := checkedGitTarget{GitTarget: target, isDirectory: info.IsDir()}
		if prior, exists := byPath[target.Path]; exists {
			if prior.Disposition != target.Disposition {
				return nil, nil, fmt.Errorf("compile Bubblewrap plan: conflicting external Git target %s", target.Path)
			}
			continue
		}
		if target.Disposition == GitTargetDispositionWritable {
			if _, denied := logicalDeny[target.Path]; denied {
				return nil, nil, fmt.Errorf("compile Bubblewrap plan: writable external Git target %s conflicts with a logical deny", target.Path)
			}
		}
		byPath[target.Path] = checked
	}
	ordered := make([]checkedGitTarget, 0, len(byPath))
	for _, target := range byPath {
		ordered = append(ordered, target)
	}
	sort.Slice(ordered, func(i, j int) bool { return ordered[i].Path < ordered[j].Path })
	var writable, denied []checkedGitTarget
	for _, target := range ordered {
		if target.Disposition == GitTargetDispositionWritable {
			writable = append(writable, target)
		} else {
			denied = append(denied, target)
		}
	}
	return writable, denied, nil
}

func validateCompilerInputs(logical Plan, codexExecutable, workingDirectory string) error {
	if err := validateAbsolutePath("Bubblewrap executable", logical.Executable); err != nil {
		return err
	}
	if len(logical.Args) != 0 || len(logical.ExtraFiles) != 0 {
		return fmt.Errorf("compile Bubblewrap plan: logical plan already contains execution arguments or descriptors")
	}
	if err := validateAbsolutePath("Codex executable", codexExecutable); err != nil {
		return err
	}
	if err := validateDirectory("working directory", workingDirectory); err != nil {
		return err
	}
	canonicalWorkingDirectory, err := filepath.EvalSymlinks(workingDirectory)
	if err != nil {
		return fmt.Errorf("compile Bubblewrap plan: resolve working directory %s: %w", workingDirectory, err)
	}
	if canonicalWorkingDirectory != workingDirectory {
		return fmt.Errorf("compile Bubblewrap plan: working directory %s is not canonical", workingDirectory)
	}
	if len(logical.Mounts) < 4 || logical.Mounts[0].Operation != MountBaseHostReadOnly || logical.Mounts[0].SourcePath != "/" || logical.Mounts[0].TargetPath != "/" || logical.Mounts[1].Operation != MountProjectReadWrite || logical.Mounts[2].Operation != MountCodexStateReadWrite || logical.Mounts[len(logical.Mounts)-1].Operation != MountForcedPolicyReadOnly {
		return fmt.Errorf("compile Bubblewrap plan: logical mount sequence is incomplete or malformed")
	}
	for index, mount := range logical.Mounts[1:] {
		if err := validateAbsolutePath("logical mount target", mount.TargetPath); err != nil {
			return err
		}
		isDeny := mount.Operation == MountDenyFile || mount.Operation == MountDenyDirectory
		if isDeny {
			if mount.SourcePath != "" {
				return fmt.Errorf("compile Bubblewrap plan: deny mount at index %d has a source path", index+1)
			}
			continue
		}
		if mount.SourcePath != mount.TargetPath {
			return fmt.Errorf("compile Bubblewrap plan: bind mount at index %d has mismatched source and target", index+1)
		}
	}
	if err := validateDirectory("logical project root", logical.Mounts[1].TargetPath); err != nil {
		return err
	}
	if err := validateDirectory("logical Codex state", logical.Mounts[2].TargetPath); err != nil {
		return err
	}
	phase := 0
	for _, mount := range logical.Mounts[3 : len(logical.Mounts)-1] {
		mountPhase := map[MountOperation]int{MountUserReadWrite: 0, MountUserReadOnly: 1, MountDenyFile: 2, MountDenyDirectory: 2}[mount.Operation]
		if mountPhase < phase || (mount.Operation != MountUserReadWrite && mount.Operation != MountUserReadOnly && mount.Operation != MountDenyFile && mount.Operation != MountDenyDirectory) {
			return fmt.Errorf("compile Bubblewrap plan: malformed logical mount ordering")
		}
		phase = mountPhase
	}
	return nil
}

type Plan struct {
	Executable string
	Args       []string
	ExtraFiles []*os.File
	Mounts     []MountExplanation
	Warnings   []string
}

func BuildPlan(executable, projectRoot, codexHome string, effective policy.EffectivePolicy) (Plan, error) {
	if err := validateAbsolutePath("executable", executable); err != nil {
		return Plan{}, err
	}
	if err := validateDirectory("project root", projectRoot); err != nil {
		return Plan{}, err
	}
	if err := validateDirectory("Codex state", codexHome); err != nil {
		return Plan{}, err
	}
	rules := effective.Rules()
	if rules == nil {
		return Plan{}, fmt.Errorf("build sandbox plan: effective policy is incomplete")
	}

	policyIndex, err := validateRules(rules)
	if err != nil {
		return Plan{}, err
	}

	mounts := []MountExplanation{
		{Operation: MountBaseHostReadOnly, SourcePath: "/", TargetPath: "/"},
		{Operation: MountProjectReadWrite, SourcePath: projectRoot, TargetPath: projectRoot},
		{Operation: MountCodexStateReadWrite, SourcePath: codexHome, TargetPath: codexHome},
	}
	for _, access := range []policy.Access{policy.AccessReadWrite, policy.AccessReadOnly, policy.AccessDeny} {
		for index, rule := range rules {
			if index == policyIndex || rule.Rule.Access != access {
				continue
			}
			operation := MountUserReadWrite
			switch access {
			case policy.AccessReadOnly:
				operation = MountUserReadOnly
			case policy.AccessDeny:
				operation = MountDenyFile
				if rule.TargetKind == policy.TargetKindDirectory {
					operation = MountDenyDirectory
				}
			}
			mounts = append(mounts, explainRule(operation, rule))
		}
	}
	mounts = append(mounts, explainRule(MountForcedPolicyReadOnly, rules[policyIndex]))

	return Plan{
		Executable: executable,
		Mounts:     mounts,
		Warnings:   effective.Warnings(),
	}, nil
}

func validateAbsolutePath(name, path string) error {
	if path == "" || !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return fmt.Errorf("build sandbox plan: %s path %q must be a clean absolute path", name, path)
	}
	return nil
}

func validateDirectory(name, path string) error {
	if err := validateAbsolutePath(name, path); err != nil {
		return err
	}
	info, err := os.Stat(path)
	if err != nil {
		return fmt.Errorf("build sandbox plan: inspect %s %s: %w", name, path, err)
	}
	if !info.IsDir() {
		return fmt.Errorf("build sandbox plan: %s %s is not a directory", name, path)
	}
	return nil
}

func validateRules(rules []policy.EffectiveRule) (int, error) {
	policyIndex := -1
	seen := make(map[string]struct{}, len(rules))
	for index, rule := range rules {
		if err := validateRule(rule); err != nil {
			return -1, err
		}
		if _, exists := seen[rule.CanonicalPath]; exists {
			return -1, fmt.Errorf("build sandbox plan: duplicate canonical target %s", rule.CanonicalPath)
		}
		seen[rule.CanonicalPath] = struct{}{}

		isPolicy := rule.RuleOrigin == policy.RuleOriginPolicy ||
			(rule.RuleOrigin == policy.RuleOriginCoalesced && rule.Rule.Access == policy.AccessReadOnly)
		if !isPolicy {
			continue
		}
		if policyIndex != -1 {
			return -1, fmt.Errorf("build sandbox plan: effective policy contains multiple active policy rules")
		}
		policyIndex = index
	}
	if policyIndex == -1 {
		return -1, fmt.Errorf("build sandbox plan: effective policy is missing its forced read-only policy rule")
	}
	return policyIndex, nil
}

func validateRule(rule policy.EffectiveRule) error {
	if err := validateAbsolutePath("rule absolute", rule.AbsolutePath); err != nil {
		return err
	}
	if err := validateAbsolutePath("rule canonical", rule.CanonicalPath); err != nil {
		return err
	}
	if rule.TargetKind != policy.TargetKindFile && rule.TargetKind != policy.TargetKindDirectory {
		return fmt.Errorf("build sandbox plan: target %s has unsupported kind %q", rule.CanonicalPath, rule.TargetKind)
	}
	switch rule.Rule.Access {
	case policy.AccessDeny, policy.AccessReadOnly, policy.AccessReadWrite:
	default:
		return fmt.Errorf("build sandbox plan: target %s has unsupported access %q", rule.CanonicalPath, rule.Rule.Access)
	}
	switch rule.RuleOrigin {
	case policy.RuleOriginExplicit, policy.RuleOriginCoalesced:
	case policy.RuleOriginImplicit:
		if rule.Rule.Access != policy.AccessDeny {
			return fmt.Errorf("build sandbox plan: implicit target %s must be denied", rule.CanonicalPath)
		}
	case policy.RuleOriginPolicy:
		if rule.Rule.Access != policy.AccessReadOnly || rule.TargetKind != policy.TargetKindFile {
			return fmt.Errorf("build sandbox plan: active policy %s must be a read-only file", rule.CanonicalPath)
		}
	default:
		return fmt.Errorf("build sandbox plan: target %s has unsupported origin %q", rule.CanonicalPath, rule.RuleOrigin)
	}
	if rule.RuleOrigin == policy.RuleOriginCoalesced && rule.Rule.Access == policy.AccessReadOnly && rule.TargetKind != policy.TargetKindFile {
		return fmt.Errorf("build sandbox plan: coalesced active policy %s must be a file", rule.CanonicalPath)
	}
	return nil
}

func explainRule(operation MountOperation, rule policy.EffectiveRule) MountExplanation {
	source := rule.CanonicalPath
	if operation == MountDenyFile || operation == MountDenyDirectory {
		source = ""
	}
	return MountExplanation{
		Operation:  operation,
		SourcePath: source,
		TargetPath: rule.CanonicalPath,
		RuleOrigin: rule.RuleOrigin,
		Reason:     rule.Rule.Reason,
	}
}
