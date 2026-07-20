package policy

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"syscall"
)

func Validate(resolvedRules []ResolvedPathRule, projectRoot, policyPath string, implicitDenyPaths []string) (EffectivePolicy, error) {
	if err := validateCanonicalDirectory(projectRoot, "project root"); err != nil {
		return EffectivePolicy{}, err
	}
	policyTarget, err := validateExistingCanonicalPath(policyPath, "active policy")
	if err != nil {
		return EffectivePolicy{}, err
	}
	if !policyTarget.isRegular {
		return EffectivePolicy{}, fmt.Errorf("validate active policy %s: policy must be a regular file", policyPath)
	}

	implicitRules, err := validateImplicitPaths(implicitDenyPaths)
	if err != nil {
		return EffectivePolicy{}, err
	}
	explicitRules, warnings, err := validateExplicitPaths(resolvedRules, projectRoot)
	if err != nil {
		return EffectivePolicy{}, err
	}
	if err := validateExplicitOverlaps(explicitRules); err != nil {
		return EffectivePolicy{}, err
	}
	sort.Strings(warnings)

	rules, err := mergeRules(explicitRules, implicitRules, policyPath, policyTarget.kind)
	if err != nil {
		return EffectivePolicy{}, err
	}
	sort.Slice(rules, func(i, j int) bool {
		leftDepth := pathDepth(rules[i].CanonicalPath)
		rightDepth := pathDepth(rules[j].CanonicalPath)
		if leftDepth != rightDepth {
			return leftDepth < rightDepth
		}
		return rules[i].CanonicalPath < rules[j].CanonicalPath
	})
	return EffectivePolicy{rules: rules, warnings: warnings}, nil
}

func validateCanonicalDirectory(path, name string) error {
	target, err := validateExistingCanonicalPath(path, name)
	if err != nil {
		return err
	}
	if target.kind != TargetKindDirectory {
		return fmt.Errorf("validate %s %s: must be a directory", name, path)
	}
	return nil
}

type targetClassification struct {
	kind      TargetKind
	isRegular bool
	linkCount uint64
}

func validateExistingCanonicalPath(path, name string) (targetClassification, error) {
	if err := validateAbsoluteCleanPath(path, name); err != nil {
		return targetClassification{}, err
	}
	canonical, err := filepath.EvalSymlinks(path)
	if err != nil {
		return targetClassification{}, fmt.Errorf("validate %s %s: %w", name, path, err)
	}
	if canonical != path {
		return targetClassification{}, fmt.Errorf("validate %s %s: path is not canonical", name, path)
	}
	info, err := os.Stat(path)
	if err != nil {
		return targetClassification{}, fmt.Errorf("validate %s %s: %w", name, path, err)
	}
	if info.IsDir() {
		return targetClassification{kind: TargetKindDirectory}, nil
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return targetClassification{}, fmt.Errorf("validate %s %s: file link count is unavailable", name, path)
	}
	return targetClassification{kind: TargetKindFile, isRegular: info.Mode().IsRegular(), linkCount: uint64(stat.Nlink)}, nil
}

func validateAbsoluteCleanPath(path, name string) error {
	if path == "" || !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return fmt.Errorf("validate %s %q: path must be absolute and clean", name, path)
	}
	return nil
}

func validateImplicitPaths(paths []string) ([]EffectiveRule, error) {
	seen := make(map[string]struct{}, len(paths))
	rules := make([]EffectiveRule, 0, len(paths))
	for _, path := range paths {
		if err := validateAbsoluteCleanPath(path, "implicit deny path"); err != nil {
			return nil, err
		}
		if _, exists := seen[path]; exists {
			return nil, fmt.Errorf("validate implicit deny path %s: duplicate canonical target", path)
		}
		seen[path] = struct{}{}
		target, err := validateExistingCanonicalPath(path, "implicit deny path")
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				continue
			}
			return nil, err
		}
		rules = append(rules, EffectiveRule{Rule: PathRule{Path: path, Access: AccessDeny}, AbsolutePath: path, CanonicalPath: path, TargetKind: target.kind, RuleOrigin: RuleOriginImplicit})
	}
	return rules, nil
}

func validateExplicitPaths(resolved []ResolvedPathRule, projectRoot string) ([]EffectiveRule, []string, error) {
	rules := make([]EffectiveRule, 0, len(resolved))
	var warnings []string
	seen := make(map[string]struct{}, len(resolved))
	for _, resolvedRule := range resolved {
		if accessStrength(resolvedRule.Rule.Access) == 0 {
			return nil, nil, fmt.Errorf("validate explicit path %s: access %q is unsupported", resolvedRule.AbsolutePath, resolvedRule.Rule.Access)
		}
		if err := validateAbsoluteCleanPath(resolvedRule.AbsolutePath, "explicit absolute path"); err != nil {
			return nil, nil, err
		}
		if resolvedRule.CanonicalPath == "" {
			if _, err := os.Lstat(resolvedRule.AbsolutePath); err == nil || !os.IsNotExist(err) {
				return nil, nil, fmt.Errorf("validate explicit path %s: missing canonical path is inconsistent with host target", resolvedRule.AbsolutePath)
			}
			if !resolvedRule.Rule.Optional {
				return nil, nil, fmt.Errorf("validate required path %s: no such file or directory; refusing to start", resolvedRule.AbsolutePath)
			}
			warnings = append(warnings, fmt.Sprintf("optional path %s is missing; it is not protected and a path created later will remain unprotected until Blindfold restarts", resolvedRule.AbsolutePath))
			continue
		}
		target, err := validateExistingCanonicalPath(resolvedRule.CanonicalPath, "explicit canonical path")
		if err != nil {
			return nil, nil, err
		}
		canonical, err := filepath.EvalSymlinks(resolvedRule.AbsolutePath)
		if err != nil || canonical != resolvedRule.CanonicalPath {
			return nil, nil, fmt.Errorf("validate explicit path %s: resolved canonical path %q is inconsistent", resolvedRule.AbsolutePath, resolvedRule.CanonicalPath)
		}
		if _, exists := seen[resolvedRule.CanonicalPath]; exists {
			return nil, nil, fmt.Errorf("validate explicit path %s: duplicate canonical target", resolvedRule.CanonicalPath)
		}
		seen[resolvedRule.CanonicalPath] = struct{}{}
		if isForbiddenExplicitTarget(resolvedRule.CanonicalPath) {
			return nil, nil, fmt.Errorf("validate explicit path %s: target is reserved", resolvedRule.CanonicalPath)
		}
		if resolvedRule.CanonicalPath == projectRoot && resolvedRule.Rule.Access != AccessReadWrite {
			return nil, nil, fmt.Errorf("validate explicit path %s: project root cannot be %s", projectRoot, resolvedRule.Rule.Access)
		}
		if resolvedRule.Rule.Access == AccessDeny && isAncestor(resolvedRule.CanonicalPath, projectRoot) {
			return nil, nil, fmt.Errorf("validate explicit path %s: deny target contains project root %s", resolvedRule.CanonicalPath, projectRoot)
		}
		if resolvedRule.Rule.Access == AccessDeny && target.kind == TargetKindFile && target.linkCount > 1 {
			return nil, nil, fmt.Errorf("validate explicit path %s: denied file has multiple hard links; remove every alias or deny each pathname", resolvedRule.CanonicalPath)
		}
		if resolvedRule.Rule.Access != AccessDeny && !target.isRegular && target.kind != TargetKindDirectory {
			return nil, nil, fmt.Errorf("validate explicit path %s: %s requires a regular file or directory", resolvedRule.CanonicalPath, resolvedRule.Rule.Access)
		}
		rules = append(rules, EffectiveRule{Rule: resolvedRule.Rule, AbsolutePath: resolvedRule.AbsolutePath, CanonicalPath: resolvedRule.CanonicalPath, TargetKind: target.kind, RuleOrigin: RuleOriginExplicit})
	}
	return rules, warnings, nil
}

func isForbiddenExplicitTarget(path string) bool {
	return path == string(filepath.Separator) || path == "/proc" || path == "/dev"
}

func validateExplicitOverlaps(rules []EffectiveRule) error {
	for i := range rules {
		for j := range rules {
			if i == j || !isAncestor(rules[i].CanonicalPath, rules[j].CanonicalPath) {
				continue
			}
			if rules[i].Rule.Access == AccessDeny {
				return fmt.Errorf("validate explicit path %s: child of denied path %s is redundant", rules[j].CanonicalPath, rules[i].CanonicalPath)
			}
			if accessStrength(rules[j].Rule.Access) < accessStrength(rules[i].Rule.Access) {
				return fmt.Errorf("validate explicit path %s: %s weakens ancestor %s with %s", rules[j].CanonicalPath, rules[j].Rule.Access, rules[i].CanonicalPath, rules[i].Rule.Access)
			}
		}
	}
	return nil
}

func mergeRules(explicit, implicit []EffectiveRule, policyPath string, policyKind TargetKind) ([]EffectiveRule, error) {
	implicit = coalesceImplicitRules(implicit)
	rules := append([]EffectiveRule(nil), explicit...)
	for _, rule := range rules {
		if rule.Rule.Access == AccessDeny && isAncestor(rule.CanonicalPath, policyPath) {
			return nil, fmt.Errorf("validate active policy %s: denied ancestor %s is invalid", policyPath, rule.CanonicalPath)
		}
	}
	for _, implicitRule := range implicit {
		if implicitRule.CanonicalPath == policyPath || isAncestor(implicitRule.CanonicalPath, policyPath) {
			return nil, fmt.Errorf("validate active policy %s: implicit deny %s conflicts with policy immutability", policyPath, implicitRule.CanonicalPath)
		}
		matched := false
		for index := range rules {
			explicitRule := &rules[index]
			if explicitRule.CanonicalPath == implicitRule.CanonicalPath {
				if explicitRule.Rule.Access != AccessDeny {
					return nil, fmt.Errorf("validate explicit path %s: %s weakens implicit deny", explicitRule.CanonicalPath, explicitRule.Rule.Access)
				}
				explicitRule.RuleOrigin = RuleOriginCoalesced
				matched = true
				break
			}
			if isAncestor(implicitRule.CanonicalPath, explicitRule.CanonicalPath) {
				return nil, fmt.Errorf("validate explicit path %s: child of implicit deny %s is redundant", explicitRule.CanonicalPath, implicitRule.CanonicalPath)
			}
		}
		if !matched {
			rules = append(rules, implicitRule)
		}
	}

	for index := range rules {
		if rules[index].CanonicalPath != policyPath {
			continue
		}
		if rules[index].Rule.Access != AccessReadOnly {
			return nil, fmt.Errorf("validate active policy %s: explicit %s is invalid", policyPath, rules[index].Rule.Access)
		}
		rules[index].RuleOrigin = RuleOriginCoalesced
		return rules, nil
	}
	rules = append(rules, EffectiveRule{Rule: PathRule{Path: policyPath, Access: AccessReadOnly}, AbsolutePath: policyPath, CanonicalPath: policyPath, TargetKind: policyKind, RuleOrigin: RuleOriginPolicy})
	return rules, nil
}

func coalesceImplicitRules(rules []EffectiveRule) []EffectiveRule {
	ordered := append([]EffectiveRule(nil), rules...)
	sort.Slice(ordered, func(i, j int) bool {
		leftDepth := pathDepth(ordered[i].CanonicalPath)
		rightDepth := pathDepth(ordered[j].CanonicalPath)
		if leftDepth != rightDepth {
			return leftDepth < rightDepth
		}
		return ordered[i].CanonicalPath < ordered[j].CanonicalPath
	})

	coalesced := make([]EffectiveRule, 0, len(ordered))
	for _, candidate := range ordered {
		isCovered := false
		for _, existing := range coalesced {
			if existing.CanonicalPath == candidate.CanonicalPath || isAncestor(existing.CanonicalPath, candidate.CanonicalPath) {
				isCovered = true
				break
			}
		}
		if !isCovered {
			coalesced = append(coalesced, candidate)
		}
	}
	return coalesced
}

func accessStrength(access Access) int {
	switch access {
	case AccessDeny:
		return 3
	case AccessReadOnly:
		return 2
	case AccessReadWrite:
		return 1
	default:
		return 0
	}
}

func isAncestor(ancestor, descendant string) bool {
	relative, err := filepath.Rel(ancestor, descendant)
	return err == nil && relative != "." && relative != ".." && !filepath.IsAbs(relative) && !strings.HasPrefix(relative, ".."+string(filepath.Separator))
}

func pathDepth(path string) int {
	depth := 0
	for path != string(filepath.Separator) {
		depth++
		path = filepath.Dir(path)
	}
	return depth
}
