// Package explain renders a compiled sandbox plan without executing it.
package explain

import (
	"fmt"
	"io"
	"strings"

	"blindfold/internal/policy"
	"blindfold/internal/sandbox"
)

type Report struct {
	PolicyPath  string
	ProjectRoot string
	Requested   []policy.ResolvedPathRule
	Effective   []policy.EffectiveRule
	Controls    []sandbox.ControlTarget
	Plan        sandbox.Plan
	Git         sandbox.GitMetadata
}

func Render(output io.Writer, report Report) error {
	if _, err := fmt.Fprintf(output, "Policy: %s\nProject: %s\nRules:\n", report.PolicyPath, report.ProjectRoot); err != nil {
		return fmt.Errorf("render explanation: %w", err)
	}
	for _, rule := range report.Requested {
		status := "invalid"
		canonical := rule.CanonicalPath
		kind := "invalid"
		if canonical == "" {
			status = "optional-missing"
			canonical = "-"
			kind = "missing"
		} else if effectiveRule, ok := exactEffectiveRule(report.Effective, canonical); ok {
			status = ruleStatus(effectiveRule.RuleOrigin)
			kind = string(effectiveRule.TargetKind)
		}
		if _, err := fmt.Fprintf(output, "  %s requested=%s absolute=%s canonical=%s access=%s type=%s optional=%t\n", status, rule.Rule.Path, rule.AbsolutePath, canonical, rule.Rule.Access, kind, rule.Rule.Optional); err != nil {
			return fmt.Errorf("render explanation: %w", err)
		}
	}
	if _, err := fmt.Fprintln(output, "Host controls:"); err != nil {
		return fmt.Errorf("render explanation: %w", err)
	}
	for _, control := range report.Controls {
		path := control.CanonicalPath
		if path == "" {
			path = control.RequestedPath
		}
		if path == "" {
			path = "-"
		}
		if _, err := fmt.Fprintf(output, "  %s path=%s presence=%s\n", control.Kind, path, control.Presence); err != nil {
			return fmt.Errorf("render explanation: %w", err)
		}
	}
	if _, err := fmt.Fprintln(output, "Mounts:"); err != nil {
		return fmt.Errorf("render explanation: %w", err)
	}
	for _, mount := range report.Plan.Mounts {
		status := mountStatus(mount)
		if _, err := fmt.Fprintf(output, "  %s operation=%s target=%s origin=%s\n", status, mount.Operation, mount.TargetPath, origin(mount.RuleOrigin)); err != nil {
			return fmt.Errorf("render explanation: %w", err)
		}
	}
	git := "Git metadata is inside the project or absent; ordinary Git remains available."
	if hasGitDeny(report.Plan.Mounts) {
		git = "warning: Git metadata is denied; repository Git operations are unavailable. External alternates and GIT_DIR are not discovered."
	} else if hasGitWritable(report.Plan.Mounts) {
		git = "Git linked-worktree metadata outside the project is writable."
	}
	network := "retained (host network namespace is shared)"
	if report.Plan.Network == sandbox.NetworkIsolated {
		network = "isolated (a private network namespace is used)"
	}
	_, err := fmt.Fprintf(output, "Network: %s.\nGit: %s\nLimitations: filesystem paths created after startup are not dynamically protected; environment values, kernel attacks, remote services, and hard-link aliases to files beneath denied directories are outside the guarantee.\n", network, git)
	if err != nil {
		return fmt.Errorf("render explanation: %w", err)
	}
	return nil
}

func RenderDryRun(output io.Writer, report Report) error {
	if err := Render(output, report); err != nil {
		return err
	}
	if _, err := fmt.Fprintln(output, "Command:"); err != nil {
		return fmt.Errorf("render dry-run: %w", err)
	}
	arguments := make([]string, 0, len(report.Plan.Args)+1)
	arguments = append(arguments, report.Plan.Executable)
	arguments = append(arguments, redactedArguments(report.Plan.Args)...)
	quoted := make([]string, len(arguments))
	for index, argument := range arguments {
		quoted[index] = shellQuote(argument)
	}
	if _, err := fmt.Fprintln(output, "  "+strings.Join(quoted, " ")); err != nil {
		return fmt.Errorf("render dry-run: %w", err)
	}
	return nil
}

func redactedArguments(arguments []string) []string {
	redacted := append([]string(nil), arguments...)
	separator := -1
	for index, argument := range redacted {
		if argument == "--" {
			separator = index
		}
	}
	if separator == -1 || separator+2 >= len(redacted) {
		return redacted
	}
	for index := separator + 2; index < len(redacted); index++ {
		if index == separator+2 && redacted[index] == "--dangerously-bypass-approvals-and-sandbox" {
			continue
		}
		redacted[index] = "<redacted-agent-argument>"
	}
	return redacted
}

func exactEffectiveRule(rules []policy.EffectiveRule, path string) (policy.EffectiveRule, bool) {
	for _, rule := range rules {
		if rule.CanonicalPath != path {
			continue
		}
		return rule, true
	}
	return policy.EffectiveRule{}, false
}

func ruleStatus(ruleOrigin policy.RuleOrigin) string {
	switch ruleOrigin {
	case policy.RuleOriginCoalesced:
		return "coalesced"
	case policy.RuleOriginImplicit:
		return "implicit"
	case policy.RuleOriginExplicit, policy.RuleOriginPolicy, "":
		return "enforced"
	default:
		return "invalid"
	}
}

func mountStatus(mount sandbox.MountExplanation) string {
	switch mount.RuleOrigin {
	case policy.RuleOriginImplicit:
		return "implicit"
	case policy.RuleOriginCoalesced:
		return "coalesced"
	}
	switch mount.Operation {
	case sandbox.MountBaseHostReadOnly, sandbox.MountProjectReadWrite, sandbox.MountAgentStateReadWrite,
		sandbox.MountGitExternalReadWrite, sandbox.MountUserReadWrite, sandbox.MountPrivateProc,
		sandbox.MountPrivateDev, sandbox.MountPrivateTmp, sandbox.MountUserReadOnly,
		sandbox.MountGitExternalDenyFile, sandbox.MountGitExternalDenyDirectory,
		sandbox.MountDenyFile, sandbox.MountDenyDirectory, sandbox.MountForcedPolicyReadOnly:
		return "enforced"
	default:
		return "invalid"
	}
}

func origin(value policy.RuleOrigin) string {
	if value == "" {
		return "system"
	}
	return string(value)
}

func hasGitDeny(mounts []sandbox.MountExplanation) bool {
	for _, mount := range mounts {
		if mount.Operation == sandbox.MountGitExternalDenyFile || mount.Operation == sandbox.MountGitExternalDenyDirectory || (strings.HasSuffix(mount.TargetPath, "/.git") && (mount.Operation == sandbox.MountDenyFile || mount.Operation == sandbox.MountDenyDirectory)) {
			return true
		}
	}
	return false
}

func hasGitWritable(mounts []sandbox.MountExplanation) bool {
	for _, mount := range mounts {
		if mount.Operation == sandbox.MountGitExternalReadWrite {
			return true
		}
	}
	return false
}

func shellQuote(value string) string {
	if value != "" && strings.IndexFunc(value, func(character rune) bool {
		return !(character >= 'a' && character <= 'z') && !(character >= 'A' && character <= 'Z') && !(character >= '0' && character <= '9') && !strings.ContainsRune("_@%+=:,./-", character)
	}) == -1 {
		return value
	}
	return "'" + strings.ReplaceAll(value, "'", "'\"'\"'") + "'"
}
