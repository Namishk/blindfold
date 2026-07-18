package sandbox

import (
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"blindfold/internal/policy"
)

func closePlanFiles(t *testing.T, plan Plan) {
	t.Helper()
	for _, file := range plan.ExtraFiles {
		if err := file.Close(); err != nil {
			t.Errorf("close plan descriptor: %v", err)
		}
	}
}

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

	plan, err := BuildPlan("/usr/bin/bwrap", fixture.project, fixture.codexHome, effective)
	if err != nil {
		t.Fatal(err)
	}
	want := Plan{
		Executable: "/usr/bin/bwrap",
		Mounts: []MountExplanation{
			{Operation: MountBaseHostReadOnly, SourcePath: "/", TargetPath: "/"},
			{Operation: MountProjectReadWrite, SourcePath: fixture.project, TargetPath: fixture.project},
			{Operation: MountAgentStateReadWrite, SourcePath: fixture.codexHome, TargetPath: fixture.codexHome},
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

	plan, err := BuildPlan("/usr/bin/bwrap", fixture.project, fixture.codexHome, effective)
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

	plan, err := BuildPlan("/usr/bin/bwrap", fixture.project, fixture.codexHome, effective)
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
		{name: "zero policy", executable: "/usr/bin/bwrap", project: fixture.project, codexHome: fixture.codexHome},
		{name: "empty executable", project: fixture.project, codexHome: fixture.codexHome, effective: valid},
		{name: "relative executable", executable: "codex", project: fixture.project, codexHome: fixture.codexHome, effective: valid},
		{name: "unclean project", executable: "/usr/bin/bwrap", project: fixture.project + "/.", codexHome: fixture.codexHome, effective: valid},
		{name: "relative Codex state", executable: "/usr/bin/bwrap", project: fixture.project, codexHome: "codex", effective: valid},
		{name: "missing Codex state", executable: "/usr/bin/bwrap", project: fixture.project, codexHome: filepath.Join(fixture.root, "missing"), effective: valid},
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

	if _, err := BuildPlan("/path/to/nonexistent/bwrap", fixture.project, fixture.codexHome, effective); err != nil {
		t.Fatal(err)
	}
}

func TestBuildBubblewrapPlanCompilesExactArgumentsAndExplanations(t *testing.T) {
	fixture := newPlanFixture(t)
	rw := fixture.directory(t, "rw")
	ro := fixture.file(t, "ro")
	denyFileOne := fixture.file(t, "deny-a")
	denyFileTwo := fixture.file(t, "deny-b")
	denyDirectory := fixture.directory(t, "deny-directory")
	gitWritable := fixture.directory(t, "git-writable")
	gitDeny := fixture.directory(t, "git-deny")
	effective := validatePlanPolicy(t, fixture, []policy.ResolvedPathRule{
		resolvedRule(rw, policy.AccessReadWrite, "build output"),
		resolvedRule(ro, policy.AccessReadOnly, "reference"),
		resolvedRule(denyFileOne, policy.AccessDeny, "secret one"),
		resolvedRule(denyFileTwo, policy.AccessDeny, "secret two"),
		resolvedRule(denyDirectory, policy.AccessDeny, "secret directory"),
	}, nil)
	logical, err := BuildPlan("/usr/bin/bwrap", fixture.project, fixture.codexHome, effective)
	if err != nil {
		t.Fatal(err)
	}

	plan, err := BuildBubblewrapPlan(logical, "/usr/bin/codex", fixture.project, []string{"exec", "printf '%s'", "--", "$HOME"}, []GitTarget{
		{Path: gitWritable, Disposition: GitTargetDispositionWritable},
		{Path: gitDeny, Disposition: GitTargetDispositionDeny},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer closePlanFiles(t, plan)
	wantArgs := []string{
		"--unshare-all", "--share-net", "--die-with-parent", "--new-session", "--cap-drop", "ALL",
		"--ro-bind", "/", "/",
		"--proc", "/proc", "--dev", "/dev", "--tmpfs", "/tmp", "--tmpfs", "/var/tmp",
		"--bind-fd", "3", fixture.project,
		"--bind-fd", "4", fixture.codexHome,
		"--bind-fd", "5", gitWritable,
		"--bind-fd", "6", rw,
		"--ro-bind-fd", "7", ro,
		"--tmpfs", gitDeny, "--chmod", "000", gitDeny, "--remount-ro", gitDeny,
		"--perms", "000", "--ro-bind-data", "8", denyFileOne,
		"--perms", "000", "--ro-bind-data", "9", denyFileTwo,
		"--tmpfs", denyDirectory, "--chmod", "000", denyDirectory, "--remount-ro", denyDirectory,
		"--ro-bind-fd", "10", fixture.policyPath,
		"--chdir", fixture.project, "--", "/usr/bin/codex", "--dangerously-bypass-approvals-and-sandbox",
		"exec", "printf '%s'", "--", "$HOME",
	}
	if !reflect.DeepEqual(plan.Args, wantArgs) {
		t.Fatalf("args mismatch\n got: %#v\nwant: %#v", plan.Args, wantArgs)
	}
	wantMounts := []MountExplanation{
		{Operation: MountBaseHostReadOnly, SourcePath: "/", TargetPath: "/"},
		{Operation: MountPrivateProc, TargetPath: "/proc"},
		{Operation: MountPrivateDev, TargetPath: "/dev"},
		{Operation: MountPrivateTmp, TargetPath: "/tmp"},
		{Operation: MountPrivateTmp, TargetPath: "/var/tmp"},
		{Operation: MountProjectReadWrite, SourcePath: fixture.project, TargetPath: fixture.project},
		{Operation: MountAgentStateReadWrite, SourcePath: fixture.codexHome, TargetPath: fixture.codexHome},
		{Operation: MountGitExternalReadWrite, SourcePath: gitWritable, TargetPath: gitWritable},
		{Operation: MountUserReadWrite, SourcePath: rw, TargetPath: rw, RuleOrigin: policy.RuleOriginExplicit, Reason: "build output"},
		{Operation: MountUserReadOnly, SourcePath: ro, TargetPath: ro, RuleOrigin: policy.RuleOriginExplicit, Reason: "reference"},
		{Operation: MountGitExternalDenyDirectory, TargetPath: gitDeny},
		{Operation: MountDenyFile, TargetPath: denyFileOne, RuleOrigin: policy.RuleOriginExplicit, Reason: "secret one"},
		{Operation: MountDenyFile, TargetPath: denyFileTwo, RuleOrigin: policy.RuleOriginExplicit, Reason: "secret two"},
		{Operation: MountDenyDirectory, TargetPath: denyDirectory, RuleOrigin: policy.RuleOriginExplicit, Reason: "secret directory"},
		{Operation: MountForcedPolicyReadOnly, SourcePath: fixture.policyPath, TargetPath: fixture.policyPath, RuleOrigin: policy.RuleOriginPolicy},
	}
	if !reflect.DeepEqual(plan.Mounts, wantMounts) {
		t.Fatalf("mounts mismatch\n got: %#v\nwant: %#v", plan.Mounts, wantMounts)
	}
	if plan.Executable != "/usr/bin/bwrap" || len(plan.ExtraFiles) != 8 {
		t.Fatalf("compiled plan = %#v", plan)
	}
	for _, file := range plan.ExtraFiles {
		if _, err := file.Stat(); err != nil {
			t.Fatalf("deny descriptor is not live: %v", err)
		}
	}
}

func TestBuildAgentBubblewrapPlanUsesAgentSpecificLaunchArguments(t *testing.T) {
	fixture := newPlanFixture(t)
	effective := validatePlanPolicy(t, fixture, nil, nil)
	logical, err := BuildPlan("/usr/bin/bwrap", fixture.project, fixture.codexHome, effective)
	if err != nil {
		t.Fatal(err)
	}
	plan, err := BuildAgentBubblewrapPlan(logical, "/usr/bin/claude", fixture.project, []string{"--dangerously-skip-permissions"}, []string{"hello"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	wantTail := []string{"--chdir", fixture.project, "--", "/usr/bin/claude", "--dangerously-skip-permissions", "hello"}
	if !reflect.DeepEqual(plan.Args[len(plan.Args)-len(wantTail):], wantTail) {
		t.Fatalf("argv tail = %#v, want %#v", plan.Args[len(plan.Args)-len(wantTail):], wantTail)
	}
}

func TestBuildAgentBubblewrapPlanCanIsolateNetwork(t *testing.T) {
	fixture := newPlanFixture(t)
	effective := validatePlanPolicy(t, fixture, nil, nil)
	logical, err := BuildPlan("/usr/bin/bwrap", fixture.project, fixture.codexHome, effective)
	if err != nil {
		t.Fatal(err)
	}
	logical.Network = NetworkIsolated
	plan, err := BuildAgentBubblewrapPlan(logical, "/usr/bin/codex", fixture.project, nil, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, argument := range plan.Args {
		if argument == "--share-net" {
			t.Fatal("isolated plan retained --share-net")
		}
	}
}

func TestBuildBubblewrapPlanClosesDescriptorsAndReturnsZeroPlanOnFailure(t *testing.T) {
	fixture := newPlanFixture(t)
	first := fixture.file(t, "deny-first")
	second := fixture.file(t, "deny-second")
	effective := validatePlanPolicy(t, fixture, []policy.ResolvedPathRule{
		resolvedRule(first, policy.AccessDeny, "first"),
		resolvedRule(second, policy.AccessDeny, "second"),
	}, nil)
	logical, err := BuildPlan("/usr/bin/bwrap", fixture.project, fixture.codexHome, effective)
	if err != nil {
		t.Fatal(err)
	}
	var opened []*os.File
	calls := 0
	opener := func(path string, flag int, mode os.FileMode) (*os.File, error) {
		calls++
		if calls == 4 {
			return nil, errors.New("injected open failure")
		}
		file, err := os.OpenFile(path, flag, mode)
		if err == nil {
			opened = append(opened, file)
		}
		return file, err
	}
	plan, err := buildBubblewrapPlan(logical, "/usr/bin/codex", fixture.project, nil, nil, opener)
	if err == nil || !reflect.DeepEqual(plan, Plan{}) {
		t.Fatalf("plan = %#v, error = %v", plan, err)
	}
	if len(opened) != 3 {
		t.Fatalf("opened descriptors = %d, want 3 before injected later failure", len(opened))
	}
	for index, file := range opened {
		if _, statErr := file.Stat(); !errors.Is(statErr, os.ErrClosed) {
			t.Fatalf("opened descriptor %d Stat error = %v, want closed", index, statErr)
		}
	}
}

func TestPrivateTempMountDetectionUsesPathBoundaries(t *testing.T) {
	tests := []struct {
		path string
		want bool
	}{
		{path: "/tmp", want: true},
		{path: "/tmp/project", want: true},
		{path: "/var/tmp/state", want: true},
		{path: "/tmp-project", want: false},
		{path: "/var/tmp-data", want: false},
		{path: "/home/test", want: false},
	}
	for _, test := range tests {
		if got := isUnderPrivateTemp(test.path); got != test.want {
			t.Errorf("isUnderPrivateTemp(%q) = %t, want %t", test.path, got, test.want)
		}
	}
}

func TestBuildBubblewrapPlanValidatesGitTargetsAndLogicalPlan(t *testing.T) {
	fixture := newPlanFixture(t)
	denied := fixture.directory(t, "denied")
	effective := validatePlanPolicy(t, fixture, []policy.ResolvedPathRule{resolvedRule(denied, policy.AccessDeny, "deny")}, nil)
	logical, err := BuildPlan("/usr/bin/bwrap", fixture.project, fixture.codexHome, effective)
	if err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		name    string
		mutate  func(Plan) Plan
		codex   string
		cwd     string
		targets []GitTarget
	}{
		{name: "empty Bubblewrap executable", mutate: func(plan Plan) Plan { plan.Executable = ""; return plan }, codex: "/usr/bin/codex", cwd: fixture.project},
		{name: "preexisting args", mutate: func(plan Plan) Plan { plan.Args = []string{"--bad"}; return plan }, codex: "/usr/bin/codex", cwd: fixture.project},
		{name: "relative Codex executable", mutate: func(plan Plan) Plan { return plan }, codex: "codex", cwd: fixture.project},
		{name: "missing working directory", mutate: func(plan Plan) Plan { return plan }, codex: "/usr/bin/codex", cwd: filepath.Join(fixture.root, "missing")},
		{name: "malformed logical order", mutate: func(plan Plan) Plan {
			plan.Mounts[3].Operation = MountUserReadOnly
			plan.Mounts = append(plan.Mounts[:4], append([]MountExplanation{{Operation: MountUserReadWrite}}, plan.Mounts[4:]...)...)
			return plan
		}, codex: "/usr/bin/codex", cwd: fixture.project},
		{name: "conflicting Git dispositions", mutate: func(plan Plan) Plan { return plan }, codex: "/usr/bin/codex", cwd: fixture.project, targets: []GitTarget{{Path: denied, Disposition: GitTargetDispositionDeny}, {Path: denied, Disposition: GitTargetDispositionWritable}}},
		{name: "Git writable conflicts with deny", mutate: func(plan Plan) Plan { return plan }, codex: "/usr/bin/codex", cwd: fixture.project, targets: []GitTarget{{Path: denied, Disposition: GitTargetDispositionWritable}}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			candidate := logical
			candidate.Args = append([]string(nil), logical.Args...)
			candidate.ExtraFiles = append([]*os.File(nil), logical.ExtraFiles...)
			candidate.Mounts = append([]MountExplanation(nil), logical.Mounts...)
			candidate.Warnings = append([]string(nil), logical.Warnings...)
			plan, buildErr := BuildBubblewrapPlan(test.mutate(candidate), test.codex, test.cwd, nil, test.targets)
			if buildErr == nil || !reflect.DeepEqual(plan, Plan{}) {
				t.Fatalf("plan = %#v, error = %v", plan, buildErr)
			}
		})
	}
}
