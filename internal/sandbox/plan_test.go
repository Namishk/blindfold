package sandbox

import (
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"blindfold/internal/policy"
)

func TestBuildPlanOrdersLogicalMountsAndCopiesWarnings(t *testing.T) {
	root := t.TempDir()
	codexHome := filepath.Join(root, "codex")
	if err := os.Mkdir(codexHome, 0o700); err != nil {
		t.Fatal(err)
	}
	path := func(name string) string { return filepath.Join(root, name) }
	rules := []policy.EffectiveRule{
		effectiveRule(path("rw-b"), policy.AccessReadWrite, policy.TargetKindDirectory, policy.RuleOriginExplicit, "write"),
		effectiveRule(path("deny-dir"), policy.AccessDeny, policy.TargetKindDirectory, policy.RuleOriginImplicit, "socket directory"),
		effectiveRule(path("ro"), policy.AccessReadOnly, policy.TargetKindFile, policy.RuleOriginExplicit, "reference"),
		effectiveRule(path("deny-file"), policy.AccessDeny, policy.TargetKindFile, policy.RuleOriginExplicit, "secret"),
		effectiveRule(path("rw-a"), policy.AccessReadWrite, policy.TargetKindFile, policy.RuleOriginCoalesced, "cache"),
		effectiveRule(path("coalesced-deny"), policy.AccessDeny, policy.TargetKindFile, policy.RuleOriginCoalesced, "control"),
		effectiveRule(path(".blindfold.toml"), policy.AccessReadOnly, policy.TargetKindFile, policy.RuleOriginPolicy, ""),
	}
	warnings := []string{"first warning", "second warning"}

	plan, err := BuildPlan("/usr/bin/codex", root, codexHome, policy.EffectivePolicy{Rules: rules, Warnings: warnings})
	if err != nil {
		t.Fatal(err)
	}
	want := Plan{
		Executable: "/usr/bin/codex",
		Mounts: []MountExplanation{
			{Operation: MountBaseHostReadOnly, SourcePath: "/", TargetPath: "/"},
			{Operation: MountProjectReadWrite, SourcePath: root, TargetPath: root},
			{Operation: MountCodexStateReadWrite, SourcePath: codexHome, TargetPath: codexHome},
			{Operation: MountUserReadWrite, SourcePath: path("rw-b"), TargetPath: path("rw-b"), RuleOrigin: policy.RuleOriginExplicit, Reason: "write"},
			{Operation: MountUserReadWrite, SourcePath: path("rw-a"), TargetPath: path("rw-a"), RuleOrigin: policy.RuleOriginCoalesced, Reason: "cache"},
			{Operation: MountUserReadOnly, SourcePath: path("ro"), TargetPath: path("ro"), RuleOrigin: policy.RuleOriginExplicit, Reason: "reference"},
			{Operation: MountDenyDirectory, TargetPath: path("deny-dir"), RuleOrigin: policy.RuleOriginImplicit, Reason: "socket directory"},
			{Operation: MountDenyFile, TargetPath: path("deny-file"), RuleOrigin: policy.RuleOriginExplicit, Reason: "secret"},
			{Operation: MountDenyFile, TargetPath: path("coalesced-deny"), RuleOrigin: policy.RuleOriginCoalesced, Reason: "control"},
			{Operation: MountForcedPolicyReadOnly, SourcePath: path(".blindfold.toml"), TargetPath: path(".blindfold.toml"), RuleOrigin: policy.RuleOriginPolicy},
		},
		Warnings: []string{"first warning", "second warning"},
	}
	if !reflect.DeepEqual(plan, want) {
		t.Fatalf("plan mismatch\n got: %#v\nwant: %#v", plan, want)
	}

	warnings[0] = "changed"
	rules[0].Rule.Reason = "changed"
	if plan.Warnings[0] != "first warning" || plan.Mounts[3].Reason != "write" {
		t.Fatalf("plan aliases effective policy input: %#v", plan)
	}
}

func TestBuildPlanRecognizesCoalescedPolicyRule(t *testing.T) {
	root := t.TempDir()
	codexHome := filepath.Join(root, "codex")
	if err := os.Mkdir(codexHome, 0o700); err != nil {
		t.Fatal(err)
	}
	policyPath := filepath.Join(root, ".blindfold.toml")
	effective := policy.EffectivePolicy{
		Rules:    []policy.EffectiveRule{effectiveRule(policyPath, policy.AccessReadOnly, policy.TargetKindFile, policy.RuleOriginCoalesced, "declared explicitly")},
		Warnings: []string{},
	}

	plan, err := BuildPlan("/usr/bin/codex", root, codexHome, effective)
	if err != nil {
		t.Fatal(err)
	}
	want := MountExplanation{Operation: MountForcedPolicyReadOnly, SourcePath: policyPath, TargetPath: policyPath, RuleOrigin: policy.RuleOriginCoalesced, Reason: "declared explicitly"}
	if len(plan.Mounts) != 4 || !reflect.DeepEqual(plan.Mounts[3], want) {
		t.Fatalf("policy mount mismatch: %#v", plan.Mounts)
	}
}

func TestBuildPlanRejectsInvalidInputsWithZeroPlan(t *testing.T) {
	root := t.TempDir()
	codexHome := filepath.Join(root, "codex")
	if err := os.Mkdir(codexHome, 0o700); err != nil {
		t.Fatal(err)
	}
	policyPath := filepath.Join(root, ".blindfold.toml")
	validRule := effectiveRule(policyPath, policy.AccessReadOnly, policy.TargetKindFile, policy.RuleOriginPolicy, "")
	valid := policy.EffectivePolicy{Rules: []policy.EffectiveRule{validRule}, Warnings: []string{}}

	tests := []struct {
		name       string
		executable string
		project    string
		codex      string
		effective  policy.EffectivePolicy
	}{
		{name: "empty executable", project: root, codex: codexHome, effective: valid},
		{name: "relative executable", executable: "codex", project: root, codex: codexHome, effective: valid},
		{name: "unclean project", executable: "/usr/bin/codex", project: root + "/.", codex: codexHome, effective: valid},
		{name: "missing Codex state", executable: "/usr/bin/codex", project: root, codex: filepath.Join(root, "missing"), effective: valid},
		{name: "nil rules", executable: "/usr/bin/codex", project: root, codex: codexHome, effective: policy.EffectivePolicy{Warnings: []string{}}},
		{name: "missing policy", executable: "/usr/bin/codex", project: root, codex: codexHome, effective: policy.EffectivePolicy{Rules: []policy.EffectiveRule{effectiveRule(filepath.Join(root, "data"), policy.AccessReadWrite, policy.TargetKindDirectory, policy.RuleOriginExplicit, "")}, Warnings: []string{}}},
		{name: "relative rule", executable: "/usr/bin/codex", project: root, codex: codexHome, effective: policy.EffectivePolicy{Rules: []policy.EffectiveRule{{Rule: validRule.Rule, AbsolutePath: "relative", CanonicalPath: policyPath, TargetKind: policy.TargetKindFile, RuleOrigin: policy.RuleOriginPolicy}}, Warnings: []string{}}},
		{name: "unsupported access", executable: "/usr/bin/codex", project: root, codex: codexHome, effective: policy.EffectivePolicy{Rules: []policy.EffectiveRule{effectiveRule(policyPath, policy.Access("other"), policy.TargetKindFile, policy.RuleOriginPolicy, "")}, Warnings: []string{}}},
		{name: "implicit read-only", executable: "/usr/bin/codex", project: root, codex: codexHome, effective: policy.EffectivePolicy{Rules: []policy.EffectiveRule{effectiveRule(filepath.Join(root, "implicit"), policy.AccessReadOnly, policy.TargetKindFile, policy.RuleOriginImplicit, ""), validRule}, Warnings: []string{}}},
		{name: "policy directory", executable: "/usr/bin/codex", project: root, codex: codexHome, effective: policy.EffectivePolicy{Rules: []policy.EffectiveRule{effectiveRule(policyPath, policy.AccessReadOnly, policy.TargetKindDirectory, policy.RuleOriginPolicy, "")}, Warnings: []string{}}},
		{name: "duplicate target", executable: "/usr/bin/codex", project: root, codex: codexHome, effective: policy.EffectivePolicy{Rules: []policy.EffectiveRule{validRule, effectiveRule(policyPath, policy.AccessDeny, policy.TargetKindFile, policy.RuleOriginExplicit, "")}, Warnings: []string{}}},
		{name: "multiple policy rules", executable: "/usr/bin/codex", project: root, codex: codexHome, effective: policy.EffectivePolicy{Rules: []policy.EffectiveRule{validRule, effectiveRule(filepath.Join(root, "other-policy"), policy.AccessReadOnly, policy.TargetKindFile, policy.RuleOriginCoalesced, "")}, Warnings: []string{}}},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			plan, err := BuildPlan(test.executable, test.project, test.codex, test.effective)
			if err == nil || !reflect.DeepEqual(plan, Plan{}) {
				t.Fatalf("BuildPlan() = (%#v, %v), want zero plan and error", plan, err)
			}
		})
	}
}

func TestBuildPlanAcceptsAndCopiesNilWarningsFromValidatedPolicy(t *testing.T) {
	root := t.TempDir()
	codexHome := filepath.Join(root, "codex")
	if err := os.Mkdir(codexHome, 0o700); err != nil {
		t.Fatal(err)
	}
	policyPath := filepath.Join(root, ".blindfold.toml")
	effective := policy.EffectivePolicy{Rules: []policy.EffectiveRule{
		effectiveRule(policyPath, policy.AccessReadOnly, policy.TargetKindFile, policy.RuleOriginPolicy, ""),
	}}

	plan, err := BuildPlan("/usr/bin/codex", root, codexHome, effective)
	if err != nil {
		t.Fatal(err)
	}
	if plan.Warnings != nil {
		t.Fatalf("Warnings = %#v, want nil", plan.Warnings)
	}
}

func TestBuildPlanDoesNotReadProtectedTargets(t *testing.T) {
	root := t.TempDir()
	codexHome := filepath.Join(root, "codex")
	if err := os.Mkdir(codexHome, 0o700); err != nil {
		t.Fatal(err)
	}
	protected := filepath.Join(root, "protected")
	if err := os.WriteFile(protected, []byte("fake secret"), 0); err != nil {
		t.Fatal(err)
	}
	policyPath := filepath.Join(root, ".blindfold.toml")
	effective := policy.EffectivePolicy{Rules: []policy.EffectiveRule{
		effectiveRule(protected, policy.AccessDeny, policy.TargetKindFile, policy.RuleOriginExplicit, "secret"),
		effectiveRule(policyPath, policy.AccessReadOnly, policy.TargetKindFile, policy.RuleOriginPolicy, ""),
	}, Warnings: []string{}}

	if _, err := BuildPlan("/path/that/does/not/exist", root, codexHome, effective); err != nil {
		t.Fatal(err)
	}
}

func effectiveRule(path string, access policy.Access, kind policy.TargetKind, origin policy.RuleOrigin, reason string) policy.EffectiveRule {
	return policy.EffectiveRule{
		Rule:          policy.PathRule{Path: path, Access: access, Reason: reason},
		AbsolutePath:  path,
		CanonicalPath: path,
		TargetKind:    kind,
		RuleOrigin:    origin,
	}
}
