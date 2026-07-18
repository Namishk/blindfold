// Package sandbox builds and executes Bubblewrap plans.
package sandbox

import (
	"fmt"
	"os"
	"path/filepath"

	"blindfold/internal/policy"
)

type MountOperation string

const (
	MountBaseHostReadOnly     MountOperation = "base-host-read-only"
	MountProjectReadWrite     MountOperation = "project-read-write"
	MountCodexStateReadWrite  MountOperation = "codex-state-read-write"
	MountUserReadWrite        MountOperation = "user-read-write"
	MountUserReadOnly         MountOperation = "user-read-only"
	MountDenyFile             MountOperation = "deny-file"
	MountDenyDirectory        MountOperation = "deny-directory"
	MountForcedPolicyReadOnly MountOperation = "forced-policy-read-only"
)

type MountExplanation struct {
	Operation  MountOperation
	SourcePath string
	TargetPath string
	RuleOrigin policy.RuleOrigin
	Reason     string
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
	if effective.Rules == nil {
		return Plan{}, fmt.Errorf("build sandbox plan: effective policy is incomplete")
	}

	policyIndex, err := validateRules(effective.Rules)
	if err != nil {
		return Plan{}, err
	}

	mounts := []MountExplanation{
		{Operation: MountBaseHostReadOnly, SourcePath: "/", TargetPath: "/"},
		{Operation: MountProjectReadWrite, SourcePath: projectRoot, TargetPath: projectRoot},
		{Operation: MountCodexStateReadWrite, SourcePath: codexHome, TargetPath: codexHome},
	}
	for _, access := range []policy.Access{policy.AccessReadWrite, policy.AccessReadOnly, policy.AccessDeny} {
		for index, rule := range effective.Rules {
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
	mounts = append(mounts, explainRule(MountForcedPolicyReadOnly, effective.Rules[policyIndex]))

	return Plan{
		Executable: executable,
		Mounts:     mounts,
		Warnings:   append([]string(nil), effective.Warnings...),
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
