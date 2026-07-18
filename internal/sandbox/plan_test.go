package sandbox

import (
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"blindfold/internal/policy"
)

type planFixture struct {
	root       string
	project    string
	codexHome  string
	policyPath string
}

func newPlanFixture(t *testing.T) planFixture {
	t.Helper()
	root := t.TempDir()
	fixture := planFixture{
		root:       root,
		project:    filepath.Join(root, "project"),
		codexHome:  filepath.Join(root, "codex"),
		policyPath: filepath.Join(root, "project", ".blindfold.toml"),
	}
	if err := os.MkdirAll(fixture.project, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(fixture.codexHome, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(fixture.policyPath, []byte("version = 1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	return fixture
}

func (fixture planFixture) file(t *testing.T, name string) string {
	t.Helper()
	path := filepath.Join(fixture.root, name)
	if err := os.WriteFile(path, []byte("fake fixture"), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func (fixture planFixture) directory(t *testing.T, name string) string {
	t.Helper()
	path := filepath.Join(fixture.root, name)
	if err := os.Mkdir(path, 0o700); err != nil {
		t.Fatal(err)
	}
	return path
}

func resolvedRule(path string, access policy.Access, reason string) policy.ResolvedPathRule {
	return policy.ResolvedPathRule{
		Rule:          policy.PathRule{Path: path, Access: access, Reason: reason},
		AbsolutePath:  path,
		CanonicalPath: path,
	}
}

func validatePlanPolicy(t *testing.T, fixture planFixture, rules []policy.ResolvedPathRule, implicit []string) policy.EffectivePolicy {
	t.Helper()
	effective, err := policy.Validate(rules, fixture.project, fixture.policyPath, implicit)
	if err != nil {
		t.Fatalf("validate fixture policy: %v", err)
	}
	return effective
}

func TestBuildPlanOrdersLogicalMounts(t *testing.T) {
	fixture := newPlanFixture(t)
	rwFile := fixture.file(t, "a-rw")
	rwDirectory := fixture.directory(t, "b-rw")
	roFile := fixture.file(t, "c-ro")
	denyFile := fixture.file(t, "d-deny")
	denyDirectory := fixture.directory(t, "e-deny")
	implicitFile := fixture.file(t, "f-implicit")
	effective := validatePlanPolicy(t, fixture, []policy.ResolvedPathRule{
		resolvedRule(rwFile, policy.AccessReadWrite, "cache"),
		resolvedRule(rwDirectory, policy.AccessReadWrite, "workspace"),
		resolvedRule(roFile, policy.AccessReadOnly, "reference"),
		resolvedRule(denyFile, policy.AccessDeny, "secret"),
		resolvedRule(denyDirectory, policy.AccessDeny, "credentials"),
	}, []string{implicitFile})

	plan, err := BuildPlan("/usr/bin/codex", fixture.project, fixture.codexHome, effective)
	if err != nil {
		t.Fatal(err)
	}
	want := Plan{
		Executable: "/usr/bin/codex",
		Mounts: []MountExplanation{
			{Operation: MountBaseHostReadOnly, SourcePath: "/", TargetPath: "/"},
			{Operation: MountProjectReadWrite, SourcePath: fixture.project, TargetPath: fixture.project},
			{Operation: MountCodexStateReadWrite, SourcePath: fixture.codexHome, TargetPath: fixture.codexHome},
			{Operation: MountUserReadWrite, SourcePath: rwFile, TargetPath: rwFile, RuleOrigin: policy.RuleOriginExplicit, Reason: "cache"},
			{Operation: MountUserReadWrite, SourcePath: rwDirectory, TargetPath: rwDirectory, RuleOrigin: policy.RuleOriginExplicit, Reason: "workspace"},
			{Operation: MountUserReadOnly, SourcePath: roFile, TargetPath: roFile, RuleOrigin: policy.RuleOriginExplicit, Reason: "reference"},
			{Operation: MountDenyFile, TargetPath: denyFile, RuleOrigin: policy.RuleOriginExplicit, Reason: "secret"},
			{Operation: MountDenyDirectory, TargetPath: denyDirectory, RuleOrigin: policy.RuleOriginExplicit, Reason: "credentials"},
			{Operation: MountDenyFile, TargetPath: implicitFile, RuleOrigin: policy.RuleOriginImplicit},
			{Operation: MountForcedPolicyReadOnly, SourcePath: fixture.policyPath, TargetPath: fixture.policyPath, RuleOrigin: policy.RuleOriginPolicy},
		},
	}
	if !reflect.DeepEqual(plan, want) {
		t.Fatalf("plan mismatch\n got: %#v\nwant: %#v", plan, want)
	}
}

func TestBuildPlanOrdersCoalescedRules(t *testing.T) {
	fixture := newPlanFixture(t)
	implicit := fixture.file(t, "implicit")
	effective := validatePlanPolicy(t, fixture, []policy.ResolvedPathRule{
		resolvedRule(implicit, policy.AccessDeny, "also explicit"),
		resolvedRule(fixture.policyPath, policy.AccessReadOnly, "declared explicitly"),
	}, []string{implicit})

	plan, err := BuildPlan("/usr/bin/codex", fixture.project, fixture.codexHome, effective)
	if err != nil {
		t.Fatal(err)
	}
	wantTail := []MountExplanation{
		{Operation: MountDenyFile, TargetPath: implicit, RuleOrigin: policy.RuleOriginCoalesced, Reason: "also explicit"},
		{Operation: MountForcedPolicyReadOnly, SourcePath: fixture.policyPath, TargetPath: fixture.policyPath, RuleOrigin: policy.RuleOriginCoalesced, Reason: "declared explicitly"},
	}
	if !reflect.DeepEqual(plan.Mounts[3:], wantTail) {
		t.Fatalf("coalesced mounts = %#v, want %#v", plan.Mounts[3:], wantTail)
	}
}

func TestBuildPlanUsesDefensiveEffectivePolicyCopies(t *testing.T) {
	fixture := newPlanFixture(t)
	missing := filepath.Join(fixture.root, "optional-missing")
	effective := validatePlanPolicy(t, fixture, []policy.ResolvedPathRule{{
		Rule:         policy.PathRule{Path: missing, Access: policy.AccessDeny, Optional: true},
		AbsolutePath: missing,
	}}, nil)
	wantWarning := "optional path " + missing + " is missing; it is not protected and a path created later will remain unprotected until Blindfold restarts"

	rules := effective.Rules()
	warnings := effective.Warnings()
	rules[0].CanonicalPath = "/forged"
	warnings[0] = "forged"

	plan, err := BuildPlan("/usr/bin/codex", fixture.project, fixture.codexHome, effective)
	if err != nil {
		t.Fatal(err)
	}
	if plan.Mounts[len(plan.Mounts)-1].TargetPath != fixture.policyPath || !reflect.DeepEqual(plan.Warnings, []string{wantWarning}) {
		t.Fatalf("mutated accessor result changed plan: %#v", plan)
	}
	plan.Warnings[0] = "changed plan"
	if !reflect.DeepEqual(effective.Warnings(), []string{wantWarning}) {
		t.Fatalf("plan aliases validated warnings: %#v", effective.Warnings())
	}
}

func TestBuildPlanRejectsInvalidInputsWithZeroPlan(t *testing.T) {
	fixture := newPlanFixture(t)
	valid := validatePlanPolicy(t, fixture, nil, nil)
	tests := []struct {
		name       string
		executable string
		project    string
		codexHome  string
		effective  policy.EffectivePolicy
	}{
		{name: "zero policy", executable: "/usr/bin/codex", project: fixture.project, codexHome: fixture.codexHome},
		{name: "empty executable", project: fixture.project, codexHome: fixture.codexHome, effective: valid},
		{name: "relative executable", executable: "codex", project: fixture.project, codexHome: fixture.codexHome, effective: valid},
		{name: "unclean project", executable: "/usr/bin/codex", project: fixture.project + "/.", codexHome: fixture.codexHome, effective: valid},
		{name: "relative Codex state", executable: "/usr/bin/codex", project: fixture.project, codexHome: "codex", effective: valid},
		{name: "missing Codex state", executable: "/usr/bin/codex", project: fixture.project, codexHome: filepath.Join(fixture.root, "missing"), effective: valid},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			plan, err := BuildPlan(test.executable, test.project, test.codexHome, test.effective)
			if err == nil || !reflect.DeepEqual(plan, Plan{}) {
				t.Fatalf("BuildPlan() = (%#v, %v), want zero plan and error", plan, err)
			}
		})
	}
}

func TestBuildPlanDoesNotInspectExecutableOrProtectedContents(t *testing.T) {
	fixture := newPlanFixture(t)
	protected := fixture.file(t, "protected")
	if err := os.Chmod(protected, 0); err != nil {
		t.Fatal(err)
	}
	effective := validatePlanPolicy(t, fixture, []policy.ResolvedPathRule{
		resolvedRule(protected, policy.AccessDeny, "fake secret"),
	}, nil)

	if _, err := BuildPlan("/path/that/does/not/exist", fixture.project, fixture.codexHome, effective); err != nil {
		t.Fatal(err)
	}
}
