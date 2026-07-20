package policy

import (
	"net"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"syscall"
	"testing"
)

type validateFixture struct {
	root       string
	policyPath string
}

func newValidateFixture(t *testing.T) validateFixture {
	t.Helper()
	root := t.TempDir()
	policyPath := filepath.Join(root, ".blindfold.toml")
	if err := os.WriteFile(policyPath, []byte("version = 1\n"), 0o644); err != nil {
		t.Fatalf("create policy: %v", err)
	}
	return validateFixture{root: root, policyPath: policyPath}
}

func (fixture validateFixture) file(t *testing.T, relative string) string {
	t.Helper()
	path := filepath.Join(fixture.root, relative)
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatalf("create parent: %v", err)
	}
	if err := os.WriteFile(path, []byte("fake"), 0o600); err != nil {
		t.Fatalf("create file: %v", err)
	}
	return path
}

func (fixture validateFixture) directory(t *testing.T, relative string) string {
	t.Helper()
	path := filepath.Join(fixture.root, relative)
	if err := os.MkdirAll(path, 0o755); err != nil {
		t.Fatalf("create directory: %v", err)
	}
	return path
}

func resolved(path string, access Access) ResolvedPathRule {
	return ResolvedPathRule{Rule: PathRule{Path: path, Access: access}, AbsolutePath: path, CanonicalPath: path}
}

func TestValidateRequiredAndOptionalMissingPaths(t *testing.T) {
	fixture := newValidateFixture(t)
	missing := filepath.Join(fixture.root, "missing")
	required := ResolvedPathRule{Rule: PathRule{Path: missing, Access: AccessDeny}, AbsolutePath: missing}
	assertValidateError(t, []ResolvedPathRule{required}, fixture, nil, "validate required path "+missing+": no such file or directory; refusing to start")

	optional := required
	optional.Rule.Optional = true
	policy, err := Validate([]ResolvedPathRule{optional}, fixture.root, fixture.policyPath, nil)
	if err != nil {
		t.Fatalf("validate optional path: %v", err)
	}
	wantWarning := "optional path " + missing + " is missing; it is not protected and a path created later will remain unprotected until Blindfold restarts"
	if !reflect.DeepEqual(policy.warnings, []string{wantWarning}) || len(policy.rules) != 1 || policy.rules[0].RuleOrigin != RuleOriginPolicy {
		t.Fatalf("effective policy = %#v, want forced policy and warning %q", policy, wantWarning)
	}
}

func TestValidateRejectsDuplicateCanonicalTargets(t *testing.T) {
	fixture := newValidateFixture(t)
	target := fixture.file(t, "target")
	first := resolved(target, AccessDeny)
	second := first
	second.Rule.Path = "alias"
	second.Rule.Access = AccessReadOnly
	assertValidateError(t, []ResolvedPathRule{first, second}, fixture, nil, "duplicate canonical target")
}

func TestValidateRejectsDeniedFileWithHardLinkAlias(t *testing.T) {
	fixture := newValidateFixture(t)
	secret := fixture.file(t, ".env")
	alias := filepath.Join(fixture.root, "harmless.txt")
	if err := os.Link(secret, alias); err != nil {
		t.Fatalf("create hard link: %v", err)
	}

	assertValidateError(t, []ResolvedPathRule{resolved(secret, AccessDeny)}, fixture, nil, "denied file has multiple hard links")
}

func TestValidateExplicitOverlapRules(t *testing.T) {
	fixture := newValidateFixture(t)
	ancestor := fixture.directory(t, "ancestor")
	child := fixture.file(t, "ancestor/child")
	tests := []struct {
		name           string
		ancestorAccess Access
		childAccess    Access
		wantError      string
	}{
		{name: "same restriction", ancestorAccess: AccessReadOnly, childAccess: AccessReadOnly},
		{name: "stronger restriction", ancestorAccess: AccessReadOnly, childAccess: AccessDeny},
		{name: "weaker restriction", ancestorAccess: AccessReadOnly, childAccess: AccessReadWrite, wantError: "weakens ancestor"},
		{name: "child below deny", ancestorAccess: AccessDeny, childAccess: AccessDeny, wantError: "child of denied path"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			rules := []ResolvedPathRule{resolved(ancestor, test.ancestorAccess), resolved(child, test.childAccess)}
			if test.wantError != "" {
				assertValidateError(t, rules, fixture, nil, test.wantError)
				return
			}
			policy, err := Validate(rules, fixture.root, fixture.policyPath, nil)
			if err != nil || len(policy.rules) != 3 {
				t.Fatalf("Validate() = %#v, %v; want three rules", policy, err)
			}
		})
	}
}

func TestValidateRecognizesDotPrefixedDescendant(t *testing.T) {
	fixture := newValidateFixture(t)
	ancestor := fixture.directory(t, "ancestor")
	dotChild := fixture.file(t, "ancestor/.secret")
	assertValidateError(t, []ResolvedPathRule{resolved(ancestor, AccessDeny), resolved(dotChild, AccessDeny)}, fixture, nil, "child of denied path")
}

func TestValidateProjectRootAndReservedTargets(t *testing.T) {
	fixture := newValidateFixture(t)
	for _, access := range []Access{AccessDeny, AccessReadOnly} {
		assertValidateError(t, []ResolvedPathRule{resolved(fixture.root, access)}, fixture, nil, "project root cannot be")
	}
	policy, err := Validate([]ResolvedPathRule{resolved(fixture.root, AccessReadWrite)}, fixture.root, fixture.policyPath, nil)
	if err != nil || len(policy.rules) != 2 {
		t.Fatalf("read-write project root = %#v, %v", policy, err)
	}
	for _, target := range []string{"/", "/proc", "/dev"} {
		assertValidateError(t, []ResolvedPathRule{resolved(target, AccessDeny)}, fixture, nil, "target is reserved")
	}
	parent := filepath.Dir(fixture.root)
	assertValidateError(t, []ResolvedPathRule{resolved(parent, AccessDeny)}, fixture, nil, "deny target contains project root")
}

func TestValidateActivePolicyIsForcedReadOnly(t *testing.T) {
	fixture := newValidateFixture(t)
	policy, err := Validate(nil, fixture.root, fixture.policyPath, nil)
	if err != nil || !reflect.DeepEqual(policy.rules, []EffectiveRule{{Rule: PathRule{Path: fixture.policyPath, Access: AccessReadOnly}, AbsolutePath: fixture.policyPath, CanonicalPath: fixture.policyPath, TargetKind: TargetKindFile, RuleOrigin: RuleOriginPolicy}}) {
		t.Fatalf("forced policy = %#v, %v", policy, err)
	}

	readOnly, err := Validate([]ResolvedPathRule{resolved(fixture.policyPath, AccessReadOnly)}, fixture.root, fixture.policyPath, nil)
	if err != nil || len(readOnly.rules) != 1 || readOnly.rules[0].RuleOrigin != RuleOriginCoalesced {
		t.Fatalf("coalesced policy = %#v, %v", readOnly, err)
	}
	for _, access := range []Access{AccessDeny, AccessReadWrite} {
		assertValidateError(t, []ResolvedPathRule{resolved(fixture.policyPath, access)}, fixture, nil, "active policy")
	}
	assertValidateError(t, []ResolvedPathRule{resolved(fixture.root, AccessDeny)}, validateFixture{root: filepath.Dir(fixture.root), policyPath: fixture.policyPath}, nil, "denied ancestor")
}

func TestValidateImplicitDenyInteractions(t *testing.T) {
	fixture := newValidateFixture(t)
	implicit := fixture.directory(t, "control")
	child := fixture.file(t, "control/socket")

	policy, err := Validate([]ResolvedPathRule{resolved(implicit, AccessDeny)}, fixture.root, fixture.policyPath, []string{implicit})
	if err != nil || len(policy.rules) != 2 || policy.rules[1].RuleOrigin != RuleOriginCoalesced {
		t.Fatalf("coalesced implicit rule = %#v, %v", policy, err)
	}
	for _, access := range []Access{AccessReadOnly, AccessReadWrite} {
		assertValidateError(t, []ResolvedPathRule{resolved(implicit, access)}, fixture, []string{implicit}, "weakens implicit deny")
	}
	assertValidateError(t, []ResolvedPathRule{resolved(child, AccessDeny)}, fixture, []string{implicit}, "child of implicit deny")

	absent := filepath.Join(fixture.root, "absent-control")
	policy, err = Validate(nil, fixture.root, fixture.policyPath, []string{absent})
	if err != nil || len(policy.rules) != 1 {
		t.Fatalf("absent implicit target = %#v, %v; want omission", policy, err)
	}
}

func TestValidateCoalescesNestedImplicitDenies(t *testing.T) {
	fixture := newValidateFixture(t)
	ancestor := fixture.directory(t, "external-git")
	descendant := fixture.directory(t, "external-git/worktrees/project")

	effective, err := Validate(nil, fixture.root, fixture.policyPath, []string{descendant, ancestor})
	if err != nil {
		t.Fatalf("Validate() error = %v", err)
	}
	want := []string{fixture.policyPath, ancestor}
	var paths []string
	for _, rule := range effective.rules {
		paths = append(paths, rule.CanonicalPath)
	}
	if !reflect.DeepEqual(paths, want) {
		t.Fatalf("implicit paths = %#v, want %#v", paths, want)
	}
}

func TestValidateClassifiesSupportedTargetsAndRejectsIPC(t *testing.T) {
	fixture := newValidateFixture(t)
	regular := fixture.file(t, "regular")
	directory := fixture.directory(t, "directory")
	policy, err := Validate([]ResolvedPathRule{resolved(regular, AccessReadOnly), resolved(directory, AccessReadWrite)}, fixture.root, fixture.policyPath, nil)
	if err != nil {
		t.Fatalf("validate supported targets: %v", err)
	}
	kinds := map[string]TargetKind{policy.rules[1].CanonicalPath: policy.rules[1].TargetKind, policy.rules[2].CanonicalPath: policy.rules[2].TargetKind}
	if kinds[regular] != TargetKindFile || kinds[directory] != TargetKindDirectory {
		t.Fatalf("target kinds = %#v", kinds)
	}

	fifo := filepath.Join(fixture.root, "fifo")
	if err := syscall.Mkfifo(fifo, 0o600); err != nil {
		t.Fatalf("create FIFO: %v", err)
	}
	socketPath := filepath.Join(fixture.root, "socket")
	listener, err := net.Listen("unix", socketPath)
	if err != nil {
		t.Fatalf("create Unix socket: %v", err)
	}
	t.Cleanup(func() {
		if err := listener.Close(); err != nil {
			t.Errorf("close Unix socket: %v", err)
		}
	})
	unsupportedTargets := []string{fifo, socketPath}
	if _, err := os.Stat("/dev/null"); err == nil {
		unsupportedTargets = append(unsupportedTargets, "/dev/null")
	}
	for _, target := range unsupportedTargets {
		for _, access := range []Access{AccessReadOnly, AccessReadWrite} {
			assertValidateError(t, []ResolvedPathRule{resolved(target, access)}, fixture, nil, "requires a regular file or directory")
		}
		policy, err := Validate([]ResolvedPathRule{resolved(target, AccessDeny)}, fixture.root, fixture.policyPath, nil)
		if err != nil || effectiveKind(policy.rules, target) != TargetKindFile {
			t.Fatalf("deny IPC %s = %#v, %v", target, policy, err)
		}
	}
}

func effectiveKind(rules []EffectiveRule, path string) TargetKind {
	for _, rule := range rules {
		if rule.CanonicalPath == path {
			return rule.TargetKind
		}
	}
	return "missing"
}

func TestValidateSortsByComponentDepthThenLexicalPath(t *testing.T) {
	fixture := newValidateFixture(t)
	a := fixture.file(t, "a")
	b := fixture.file(t, "b")
	deep := fixture.file(t, "nested/deep")
	policy, err := Validate([]ResolvedPathRule{resolved(deep, AccessDeny), resolved(b, AccessDeny), resolved(a, AccessDeny)}, fixture.root, fixture.policyPath, nil)
	if err != nil {
		t.Fatalf("validate: %v", err)
	}
	var paths []string
	for _, rule := range policy.rules {
		paths = append(paths, rule.CanonicalPath)
	}
	want := []string{fixture.policyPath, a, b, deep}
	if !reflect.DeepEqual(paths, want) {
		t.Fatalf("paths = %#v, want %#v", paths, want)
	}
}

func TestValidateDoesNotMutateInputs(t *testing.T) {
	fixture := newValidateFixture(t)
	target := fixture.file(t, "target")
	rules := []ResolvedPathRule{resolved(target, AccessDeny)}
	implicit := []string{target}
	wantRules := append([]ResolvedPathRule(nil), rules...)
	wantImplicit := append([]string(nil), implicit...)
	if _, err := Validate(rules, fixture.root, fixture.policyPath, implicit); err != nil {
		t.Fatalf("validate: %v", err)
	}
	if !reflect.DeepEqual(rules, wantRules) || !reflect.DeepEqual(implicit, wantImplicit) {
		t.Fatalf("inputs mutated: rules %#v implicit %#v", rules, implicit)
	}
}

func TestValidateRejectsMalformedInputsWithZeroPolicy(t *testing.T) {
	fixture := newValidateFixture(t)
	target := fixture.file(t, "target")
	tests := []struct {
		name       string
		rules      []ResolvedPathRule
		root       string
		policyPath string
		implicit   []string
	}{
		{name: "relative root", root: ".", policyPath: fixture.policyPath},
		{name: "unclean policy", root: fixture.root, policyPath: fixture.root + "/nested/../.blindfold.toml"},
		{name: "relative absolute path", root: fixture.root, policyPath: fixture.policyPath, rules: []ResolvedPathRule{{Rule: PathRule{Access: AccessDeny}, AbsolutePath: "target", CanonicalPath: target}}},
		{name: "wrong canonical path", root: fixture.root, policyPath: fixture.policyPath, rules: []ResolvedPathRule{{Rule: PathRule{Access: AccessDeny}, AbsolutePath: target, CanonicalPath: fixture.root}}},
		{name: "unsupported access", root: fixture.root, policyPath: fixture.policyPath, rules: []ResolvedPathRule{resolved(target, Access("other"))}},
		{name: "relative implicit", root: fixture.root, policyPath: fixture.policyPath, implicit: []string{"socket"}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			policy, err := Validate(test.rules, test.root, test.policyPath, test.implicit)
			if err == nil || !reflect.DeepEqual(policy, EffectivePolicy{}) {
				t.Fatalf("Validate() = %#v, %v; want zero policy and error", policy, err)
			}
		})
	}
}

func assertValidateError(t *testing.T, rules []ResolvedPathRule, fixture validateFixture, implicit []string, want string) {
	t.Helper()
	policy, err := Validate(rules, fixture.root, fixture.policyPath, implicit)
	if !reflect.DeepEqual(policy, EffectivePolicy{}) {
		t.Fatalf("policy = %#v, want zero value", policy)
	}
	if err == nil || !strings.Contains(err.Error(), want) {
		t.Fatalf("error = %v, want text %q", err, want)
	}
}
