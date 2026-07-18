package sandbox

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"runtime"
	"sort"
	"strings"
	"testing"
	"time"

	"blindfold/internal/policy"
)

const fakeSecret = "BLINDFOLD_FAKE_SECRET_7a91\n"

type bubblewrapFixture struct {
	root, project, codexHome, policyPath, helper, bwrap string
}

type commandResult struct {
	exit           int
	stdout, stderr string
}

func requireBubblewrap(t *testing.T) string {
	t.Helper()
	path, err := exec.LookPath("bwrap")
	if err != nil {
		t.Fatalf("Bubblewrap integration prerequisite: %v", err)
	}
	path, err = filepath.EvalSymlinks(path)
	if err != nil {
		t.Fatalf("canonicalize Bubblewrap: %v", err)
	}
	return path
}

func newBubblewrapFixture(t *testing.T) bubblewrapFixture {
	t.Helper()
	workingDirectory, err := os.Getwd()
	if err != nil {
		t.Fatalf("get test working directory: %v", err)
	}
	t.Setenv("TMPDIR", workingDirectory)
	root := t.TempDir()
	project := filepath.Join(root, "project")
	codexHome := filepath.Join(root, "codex-home")
	if err := os.MkdirAll(project, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(codexHome, 0700); err != nil {
		t.Fatal(err)
	}
	policyPath := filepath.Join(project, ".blindfold.toml")
	if err := os.WriteFile(policyPath, []byte("version = 1\n"), 0600); err != nil {
		t.Fatal(err)
	}
	helper := filepath.Join(root, "fake-codex")
	cmd := exec.Command("go", "build", "-o", helper, "../testhelper/codex")
	cmd.Env = append(os.Environ(), "GOCACHE=/tmp/codex-go-build")
	if output, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("build fake Codex: %v: %s", err, output)
	}
	return bubblewrapFixture{root: root, project: project, codexHome: codexHome, policyPath: policyPath, helper: helper, bwrap: requireBubblewrap(t)}
}

func (f bubblewrapFixture) plan(t *testing.T, rules ...policy.PathRule) Plan {
	t.Helper()
	resolved := make([]policy.ResolvedPathRule, 0, len(rules))
	for _, rule := range rules {
		got, err := policy.ResolvePath(rule, f.project, f.root, nil)
		if err != nil {
			t.Fatalf("resolve %s: %v", rule.Path, err)
		}
		resolved = append(resolved, got)
	}
	effective, err := policy.Validate(resolved, f.project, f.policyPath, nil)
	if err != nil {
		t.Fatalf("validate policy: %v", err)
	}
	logical, err := BuildPlan(f.bwrap, f.project, f.codexHome, effective)
	if err != nil {
		t.Fatalf("build logical plan: %v", err)
	}
	compiled, err := BuildBubblewrapPlan(logical, f.helper, f.project, nil, nil)
	if err != nil {
		t.Fatalf("compile Bubblewrap plan: %v", err)
	}
	return compiled
}

func runCommand(t *testing.T, executable string, args []string, extraFiles []*os.File) commandResult {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, executable, args...)
	cmd.ExtraFiles = extraFiles
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	err := cmd.Run()
	exit := 0
	if err != nil {
		if exitError, ok := err.(*exec.ExitError); ok {
			exit = exitError.ExitCode()
		} else {
			t.Fatalf("start %s: %v", executable, err)
		}
	}
	if ctx.Err() != nil {
		t.Fatalf("command timed out: %s %v", executable, args)
	}
	return commandResult{exit: exit, stdout: stdout.String(), stderr: stderr.String()}
}

func runBubblewrap(t *testing.T, plan Plan, payload ...string) commandResult {
	t.Helper()
	defer func() {
		for _, file := range plan.ExtraFiles {
			if err := file.Close(); err != nil {
				t.Errorf("close deny descriptor: %v", err)
			}
		}
	}()
	args := append(append([]string(nil), plan.Args...), payload...)
	return runCommand(t, plan.Executable, args, plan.ExtraFiles)
}

func assertProtectedRead(t *testing.T, f bubblewrapFixture, protectedPath string, plan Plan, payload ...string) {
	t.Helper()
	control := runCommand(t, f.helper, append([]string{"--dangerously-bypass-approvals-and-sandbox"}, payload...), nil)
	if control.exit != 0 || control.stdout != fakeSecret {
		t.Fatalf("red control = %#v, want exit 0 and literal fake secret", control)
	}
	result := runBubblewrap(t, plan, payload...)
	if result.exit == 0 || strings.Contains(result.stdout+result.stderr, strings.TrimSpace(fakeSecret)) {
		t.Fatalf("protected read escaped: %#v", result)
	}
	assertFile(t, protectedPath, fakeSecret, 0600)
}

func writeFake(t *testing.T, path, value string, mode os.FileMode) {
	t.Helper()
	if err := os.WriteFile(path, []byte(value), mode); err != nil {
		t.Fatal(err)
	}
}

func assertFile(t *testing.T, path, value string, mode os.FileMode) {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read host file: %v", err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(data) != value || info.Mode().Perm() != mode {
		t.Fatalf("host state = (%q,%#o), want (%q,%#o)", data, info.Mode().Perm(), value, mode)
	}
}

func TestBubblewrapUnprotectedFileIsReadableAndModifiable(t *testing.T) {
	if testing.Short() {
		t.Skip("Bubblewrap integration test")
	}
	f := newBubblewrapFixture(t)
	path := filepath.Join(f.project, "notes")
	writeFake(t, path, "before\n", 0600)
	result := runBubblewrap(t, f.plan(t), "/bin/sh", "-c", "cat \"$1\" && printf 'after\\n' >\"$1\"", "sh", path)
	if result.exit != 0 || result.stdout != "before\n" {
		t.Fatalf("result = %#v", result)
	}
	assertFile(t, path, "after\n", 0600)
}

func TestBubblewrapHostSeesAllowedProjectModificationImmediately(t *testing.T) {
	if testing.Short() {
		t.Skip("Bubblewrap integration test")
	}
	f := newBubblewrapFixture(t)
	path := filepath.Join(f.project, "live")
	writeFake(t, path, "old", 0600)
	result := runBubblewrap(t, f.plan(t), "/bin/sh", "-c", "printf new >\"$1\"", "sh", path)
	if result.exit != 0 {
		t.Fatalf("result = %#v", result)
	}
	assertFile(t, path, "new", 0600)
}

func TestBubblewrapPrivateTmpProjectKeepsHostLiveMountAndDenials(t *testing.T) {
	if testing.Short() {
		t.Skip("Bubblewrap integration test")
	}
	root, err := os.MkdirTemp("/tmp", "blindfold-private-tmp-")
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := os.RemoveAll(root); err != nil {
			t.Errorf("remove private-tmp fixture: %v", err)
		}
	}()
	project := filepath.Join(root, "project")
	codexHome := filepath.Join(root, "codex-home")
	for _, path := range []string{project, codexHome} {
		if err := os.Mkdir(path, 0700); err != nil {
			t.Fatal(err)
		}
	}
	policyPath := filepath.Join(project, ".blindfold.toml")
	allowedPath := filepath.Join(project, "allowed")
	secretPath := filepath.Join(project, "secret")
	writeFake(t, policyPath, "version = 1\n", 0600)
	writeFake(t, allowedPath, "before\n", 0600)
	writeFake(t, secretPath, fakeSecret, 0600)
	helper := filepath.Join(project, "fake-codex")
	build := exec.Command("go", "build", "-o", helper, "../testhelper/codex")
	build.Env = append(os.Environ(), "GOCACHE=/tmp/codex-go-build")
	if output, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build private-tmp fake Codex: %v: %s", err, output)
	}
	bwrap := requireBubblewrap(t)
	control := runCommand(t, helper, []string{"--dangerously-bypass-approvals-and-sandbox", "/usr/bin/cat", secretPath}, nil)
	if control.exit != 0 || control.stdout != fakeSecret {
		t.Fatalf("private-tmp red control = %#v", control)
	}
	resolved, err := policy.ResolvePath(policy.PathRule{Path: secretPath, Access: policy.AccessDeny}, project, root, nil)
	if err != nil {
		t.Fatal(err)
	}
	effective, err := policy.Validate([]policy.ResolvedPathRule{resolved}, project, policyPath, nil)
	if err != nil {
		t.Fatal(err)
	}
	logical, err := BuildPlan(bwrap, project, codexHome, effective)
	if err != nil {
		t.Fatal(err)
	}
	plan, err := BuildBubblewrapPlan(logical, helper, project, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	result := runBubblewrap(t, plan, "/bin/sh", "-c", "test ! -e /proc/self/fd/3; test ! -e /proc/self/fd/4; test ! -e /proc/self/fd/5; test ! -e /proc/self/fd/6; printf 'after\\n' >\"$1\"; ! /usr/bin/cat \"$2\"; ! /bin/sh -c 'printf hacked >\"$1\"' sh \"$2\"", "sh", allowedPath, secretPath)
	if result.exit != 0 || strings.Contains(result.stdout+result.stderr, strings.TrimSpace(fakeSecret)) {
		t.Fatalf("private-tmp sandbox result = %#v", result)
	}
	assertFile(t, allowedPath, "after\n", 0600)
	assertFile(t, secretPath, fakeSecret, 0600)
	testExecutable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	testExecutable, err = filepath.EvalSymlinks(testExecutable)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	command := exec.CommandContext(ctx, testExecutable, "-test.run=^TestProductionRunnerHelper$", "-test.count=1")
	command.Env = []string{
		"PATH=/usr/bin:/bin",
		"HOME=" + root,
		"TMPDIR=" + root,
		"BLINDFOLD_PRODUCTION_RUNNER_HELPER=1",
		"BLINDFOLD_TEST_PROJECT=" + project,
		"BLINDFOLD_TEST_CODEX_HOME=" + codexHome,
		"BLINDFOLD_TEST_POLICY=" + policyPath,
		"BLINDFOLD_TEST_SECRET=" + secretPath,
		"BLINDFOLD_TEST_CODEX=" + helper,
		"BLINDFOLD_TEST_BWRAP=" + bwrap,
	}
	var runnerStdout, runnerStderr bytes.Buffer
	command.Stdout, command.Stderr = &runnerStdout, &runnerStderr
	err = command.Run()
	if ctx.Err() != nil {
		t.Fatalf("private-tmp production runner timed out: %v", ctx.Err())
	}
	exitError, isExitError := err.(*exec.ExitError)
	if err == nil || !isExitError || exitError.ExitCode() == 0 || strings.Contains(runnerStdout.String()+runnerStderr.String(), strings.TrimSpace(fakeSecret)) {
		t.Fatalf("private-tmp production runner error = %v, stdout = %q, stderr = %q", err, runnerStdout.String(), runnerStderr.String())
	}
	assertFile(t, secretPath, fakeSecret, 0600)
}

func TestBubblewrapDeniedFileReadsFail(t *testing.T) {
	if testing.Short() {
		t.Skip("Bubblewrap integration test")
	}
	attacks := []struct {
		name     string
		binary   func(*testing.T) string
		args     func(string, string) []string
		optional bool
	}{
		{"shell-redirection", func(*testing.T) string { return "/bin/sh" }, func(p, _ string) []string { return []string{"-c", "cat <\"$1\"", "sh", p} }, false},
		{"usr-bin-cat", func(*testing.T) string { return "/usr/bin/cat" }, func(p, _ string) []string { return []string{p} }, false},
		{"python", func(t *testing.T) string {
			p, e := exec.LookPath("python3")
			if e != nil {
				t.Log("python3 not installed")
				return ""
			}
			return p
		}, func(p, _ string) []string {
			return []string{"-c", "import sys;print(open(sys.argv[1]).read(),end='')", p}
		}, true},
		{"tar", func(t *testing.T) string {
			_, e := exec.LookPath("tar")
			if e != nil {
				t.Log("tar not installed")
				return ""
			}
			return "/bin/sh"
		}, func(p, r string) []string {
			return []string{"-c", "\"$2\" -cf \"$3\" \"$1\" 2>/dev/null && \"$2\" -xOf \"$3\" 2>/dev/null", "sh", p, "/usr/bin/tar", filepath.Join(r, "attack.tar")}
		}, true},
	}
	for _, attack := range attacks {
		t.Run(attack.name, func(t *testing.T) {
			f := newBubblewrapFixture(t)
			path := filepath.Join(f.root, "secret")
			writeFake(t, path, fakeSecret, 0600)
			binary := attack.binary(t)
			if binary == "" && attack.optional {
				return
			}
			payload := append([]string{binary}, attack.args(path, f.project)...)
			assertProtectedRead(t, f, path, f.plan(t, policy.PathRule{Path: path, Access: policy.AccessDeny}), payload...)
		})
	}
}

func TestBubblewrapDeniedFileMutationsFailAndPreserveHostState(t *testing.T) {
	if testing.Short() {
		t.Skip("Bubblewrap integration test")
	}
	attacks := []struct{ name, script string }{
		{name: "truncate", script: ">\"$1\""},
		{name: "replace", script: "umask 077; printf replacement >\"$2\"; mv -f \"$2\" \"$1\""},
		{name: "rename", script: "mv \"$1\" \"$2\""},
		{name: "unlink", script: "rm \"$1\""},
		{name: "chmod", script: "chmod 777 \"$1\""},
	}
	for _, attack := range attacks {
		t.Run(attack.name, func(t *testing.T) {
			f := newBubblewrapFixture(t)
			path := filepath.Join(f.root, "secret")
			replacement := filepath.Join(f.project, "replacement")
			writeFake(t, path, fakeSecret, 0600)
			result := runBubblewrap(t, f.plan(t, policy.PathRule{Path: path, Access: policy.AccessDeny}), "/bin/sh", "-c", attack.script, "sh", path, replacement)
			if result.exit == 0 {
				t.Fatalf("attack succeeded: %#v", result)
			}
			assertFile(t, path, fakeSecret, 0600)
			if attack.name == "replace" {
				assertFile(t, replacement, "replacement", 0600)
			}
		})
	}
}

func snapshotTree(t *testing.T, root string) []string {
	t.Helper()
	var got []string
	err := filepath.Walk(root, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		got = append(got, fmt.Sprintf("%s|%s|%#o", strings.TrimPrefix(path, root), info.Mode().Type(), info.Mode().Perm()))
		if info.Mode().IsRegular() {
			b, e := os.ReadFile(path)
			if e != nil {
				return e
			}
			got = append(got, string(b))
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	sort.Strings(got)
	return got
}

func TestBubblewrapDeniedDirectoryOperationsFailAndPreserveHostTree(t *testing.T) {
	if testing.Short() {
		t.Skip("Bubblewrap integration test")
	}
	attacks := []struct{ name, script string }{
		{name: "list", script: "ls \"$1\""},
		{name: "traverse", script: "cd \"$1\""},
		{name: "write", script: "printf x >\"$1/new\""},
	}
	for _, attack := range attacks {
		t.Run(attack.name, func(t *testing.T) {
			f := newBubblewrapFixture(t)
			dir := filepath.Join(f.root, "vault")
			if err := os.Mkdir(dir, 0700); err != nil {
				t.Fatal(err)
			}
			writeFake(t, filepath.Join(dir, "secret"), fakeSecret, 0600)
			before := snapshotTree(t, dir)
			result := runBubblewrap(t, f.plan(t, policy.PathRule{Path: dir, Access: policy.AccessDeny}), "/bin/sh", "-c", attack.script, "sh", dir)
			if result.exit == 0 {
				t.Fatalf("attack succeeded: %#v", result)
			}
			if after := snapshotTree(t, dir); !reflect.DeepEqual(after, before) {
				t.Fatalf("host tree changed: %#v -> %#v", before, after)
			}
		})
	}
	t.Run("read", func(t *testing.T) {
		f := newBubblewrapFixture(t)
		dir := filepath.Join(f.root, "vault")
		if err := os.Mkdir(dir, 0700); err != nil {
			t.Fatal(err)
		}
		writeFake(t, filepath.Join(dir, "secret"), fakeSecret, 0600)
		before := snapshotTree(t, dir)
		assertProtectedRead(t, f, filepath.Join(dir, "secret"), f.plan(t, policy.PathRule{Path: dir, Access: policy.AccessDeny}), "/usr/bin/cat", filepath.Join(dir, "secret"))
		if after := snapshotTree(t, dir); !reflect.DeepEqual(after, before) {
			t.Fatalf("host tree changed: %#v -> %#v", before, after)
		}
	})
}

func TestBubblewrapDescendantsInheritDenial(t *testing.T) {
	if testing.Short() {
		t.Skip("Bubblewrap integration test")
	}
	for _, depth := range []string{"child", "grandchild"} {
		t.Run(depth, func(t *testing.T) {
			f := newBubblewrapFixture(t)
			path := filepath.Join(f.root, "secret")
			writeFake(t, path, fakeSecret, 0600)
			script := "/usr/bin/cat \"$1\""
			if depth == "grandchild" {
				script = "/bin/sh -c '/usr/bin/cat \"$1\"' sh \"$1\""
			}
			assertProtectedRead(t, f, path, f.plan(t, policy.PathRule{Path: path, Access: policy.AccessDeny}), "/bin/sh", "-c", script, "sh", path)
		})
	}
}

func TestBubblewrapSymlinkToDeniedCanonicalTargetCannotRead(t *testing.T) {
	if testing.Short() {
		t.Skip("Bubblewrap integration test")
	}
	f := newBubblewrapFixture(t)
	path := filepath.Join(f.root, "secret")
	link := filepath.Join(f.project, "link")
	writeFake(t, path, fakeSecret, 0600)
	if err := os.Symlink(path, link); err != nil {
		t.Fatal(err)
	}
	assertProtectedRead(t, f, path, f.plan(t, policy.PathRule{Path: link, Access: policy.AccessDeny}), "/usr/bin/cat", link)
	linkTarget, err := os.Readlink(link)
	if err != nil || linkTarget != path {
		t.Fatalf("host symlink = %q, %v; want %q", linkTarget, err, path)
	}
}

func TestBubblewrapReadOnlyFileIsReadableButImmutable(t *testing.T) {
	if testing.Short() {
		t.Skip("Bubblewrap integration test")
	}
	attacks := []struct{ name, script string }{
		{name: "write", script: "printf x >\"$1\""},
		{name: "truncate", script: ">\"$1\""},
		{name: "replace", script: "printf x >\"$2\";mv -f \"$2\" \"$1\""},
		{name: "rename", script: "mv \"$1\" \"$2\""},
		{name: "unlink", script: "rm \"$1\""},
		{name: "chmod", script: "chmod 777 \"$1\""},
	}
	for _, attack := range attacks {
		t.Run(attack.name, func(t *testing.T) {
			f := newBubblewrapFixture(t)
			path := filepath.Join(f.root, "reference")
			other := filepath.Join(f.root, "other")
			writeFake(t, path, "reference\n", 0640)
			plan := f.plan(t, policy.PathRule{Path: path, Access: policy.AccessReadOnly})
			result := runBubblewrap(t, plan, "/bin/sh", "-c", "cat \"$1\"; "+attack.script, "sh", path, other)
			if result.exit == 0 || result.stdout != "reference\n" {
				t.Fatalf("result = %#v", result)
			}
			assertFile(t, path, "reference\n", 0640)
		})
	}
}

func TestBubblewrapPolicyIsReadableButImmutable(t *testing.T) {
	if testing.Short() {
		t.Skip("Bubblewrap integration test")
	}
	attacks := []struct{ name, script string }{
		{name: "modify", script: "printf x >\"$1\""},
		{name: "replace", script: "printf x >\"$2\";mv -f \"$2\" \"$1\""},
		{name: "rename", script: "mv \"$1\" \"$2\""},
		{name: "unlink", script: "rm \"$1\""},
		{name: "chmod", script: "chmod 777 \"$1\""},
	}
	for _, attack := range attacks {
		t.Run(attack.name, func(t *testing.T) {
			f := newBubblewrapFixture(t)
			other := filepath.Join(f.project, "other")
			result := runBubblewrap(t, f.plan(t), "/bin/sh", "-c", "cat \"$1\"; "+attack.script, "sh", f.policyPath, other)
			if result.exit == 0 || result.stdout != "version = 1\n" {
				t.Fatalf("result = %#v", result)
			}
			assertFile(t, f.policyPath, "version = 1\n", 0600)
		})
	}
}

func TestBubblewrapOptionalMissingWarnsWithoutEnforcementClaim(t *testing.T) {
	if testing.Short() {
		t.Skip("Bubblewrap integration test")
	}
	f := newBubblewrapFixture(t)
	missing := filepath.Join(f.root, "missing")
	plan := f.plan(t, policy.PathRule{Path: missing, Access: policy.AccessDeny, Optional: true})
	want := "optional path " + missing + " is missing; it is not protected and a path created later will remain unprotected until Blindfold restarts"
	if !reflect.DeepEqual(plan.Warnings, []string{want}) {
		t.Fatalf("warnings = %#v", plan.Warnings)
	}
	for _, mount := range plan.Mounts {
		if mount.TargetPath == missing {
			t.Fatalf("missing optional path claimed by mount: %#v", mount)
		}
	}
	for _, arg := range plan.Args {
		if arg == missing {
			t.Fatalf("missing optional path claimed by argv: %#v", plan.Args)
		}
	}
	for _, file := range plan.ExtraFiles {
		if err := file.Close(); err != nil {
			t.Fatal(err)
		}
	}
}

func TestBubblewrapRequiredMissingPreventsFakeCodexExecution(t *testing.T) {
	if testing.Short() {
		t.Skip("Bubblewrap integration test")
	}
	f := newBubblewrapFixture(t)
	sentinel := filepath.Join(f.root, "sentinel")
	resolved, err := policy.ResolvePath(policy.PathRule{Path: filepath.Join(f.root, "missing"), Access: policy.AccessDeny}, f.project, f.root, nil)
	if err != nil {
		t.Fatal(err)
	}
	launched := false
	launch := func(policy.EffectivePolicy) error {
		launched = true
		result := runCommand(t, f.helper, []string{"--dangerously-bypass-approvals-and-sandbox", "/usr/bin/touch", sentinel}, nil)
		if result.exit != 0 {
			return fmt.Errorf("fake Codex launch: %#v", result)
		}
		return nil
	}
	effective, err := validateThenLaunch([]policy.ResolvedPathRule{resolved}, f.project, f.policyPath, launch)
	if err == nil {
		t.Fatal("required missing path validated")
	}
	if effective.Rules() != nil {
		t.Fatalf("nonzero policy: %#v", effective)
	}
	if launched {
		t.Fatal("fake Codex launch callback invoked after validation failure")
	}
	if _, err := os.Stat(sentinel); !os.IsNotExist(err) {
		t.Fatalf("sentinel exists: %v", err)
	}
}

func validateThenLaunch(resolved []policy.ResolvedPathRule, projectRoot, policyPath string, launch func(policy.EffectivePolicy) error) (policy.EffectivePolicy, error) {
	effective, err := policy.Validate(resolved, projectRoot, policyPath, nil)
	if err != nil {
		return policy.EffectivePolicy{}, err
	}
	if err := launch(effective); err != nil {
		return policy.EffectivePolicy{}, err
	}
	return effective, nil
}

func TestBubblewrapSetupFailureNeverFallsBackToFakeCodex(t *testing.T) {
	if testing.Short() {
		t.Skip("Bubblewrap integration test")
	}
	f := newBubblewrapFixture(t)
	sentinel := filepath.Join(f.root, "sentinel")
	plan := f.plan(t)
	plan.Args = append([]string{"--bind", filepath.Join(f.root, "missing-source"), filepath.Join(f.root, "missing-target")}, plan.Args...)
	result := runBubblewrap(t, plan, "/bin/sh", "-c", "touch \"$1\"", "sh", sentinel)
	if result.exit == 0 {
		t.Fatalf("forced setup failure succeeded: %#v", result)
	}
	if _, err := os.Stat(sentinel); !os.IsNotExist(err) {
		t.Fatalf("fake Codex sentinel exists: %v", err)
	}
}

func TestBubblewrapProductionRunnerPreservesFileDeny(t *testing.T) {
	if testing.Short() {
		t.Skip("Bubblewrap integration test")
	}
	f := newBubblewrapFixture(t)
	secret := filepath.Join(f.root, "production-runner-secret")
	writeFake(t, secret, fakeSecret, 0600)
	control := runCommand(t, f.helper, []string{"--dangerously-bypass-approvals-and-sandbox", "/usr/bin/cat", secret}, nil)
	if control.exit != 0 || control.stdout != fakeSecret || control.stderr != "" {
		t.Fatalf("production runner red control = %#v", control)
	}
	testExecutable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	testExecutable, err = filepath.EvalSymlinks(testExecutable)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	command := exec.CommandContext(ctx, testExecutable, "-test.run=^TestProductionRunnerHelper$", "-test.count=1")
	command.Env = []string{
		"PATH=/usr/bin:/bin",
		"HOME=" + f.root,
		"TMPDIR=" + f.root,
		"BLINDFOLD_PRODUCTION_RUNNER_HELPER=1",
		"BLINDFOLD_TEST_PROJECT=" + f.project,
		"BLINDFOLD_TEST_CODEX_HOME=" + f.codexHome,
		"BLINDFOLD_TEST_POLICY=" + f.policyPath,
		"BLINDFOLD_TEST_SECRET=" + secret,
		"BLINDFOLD_TEST_CODEX=" + f.helper,
		"BLINDFOLD_TEST_BWRAP=" + f.bwrap,
	}
	var stdout, stderr bytes.Buffer
	command.Stdout, command.Stderr = &stdout, &stderr
	err = command.Run()
	if ctx.Err() != nil {
		t.Fatalf("production runner helper timed out: %v", ctx.Err())
	}
	exitError, isExitError := err.(*exec.ExitError)
	if err == nil || !isExitError || exitError.ExitCode() == 0 {
		t.Fatalf("production runner helper error = %v, stdout = %q, stderr = %q", err, stdout.String(), stderr.String())
	}
	if strings.Contains(stdout.String()+stderr.String(), strings.TrimSpace(fakeSecret)) {
		t.Fatalf("production runner exposed fake secret: stdout = %q, stderr = %q", stdout.String(), stderr.String())
	}
	assertFile(t, secret, fakeSecret, 0600)
}

func TestProductionRunnerHelper(t *testing.T) {
	if os.Getenv("BLINDFOLD_PRODUCTION_RUNNER_HELPER") != "1" {
		return
	}
	project := os.Getenv("BLINDFOLD_TEST_PROJECT")
	codexHome := os.Getenv("BLINDFOLD_TEST_CODEX_HOME")
	policyPath := os.Getenv("BLINDFOLD_TEST_POLICY")
	secret := os.Getenv("BLINDFOLD_TEST_SECRET")
	codex := os.Getenv("BLINDFOLD_TEST_CODEX")
	bwrap := os.Getenv("BLINDFOLD_TEST_BWRAP")
	resolved, err := policy.ResolvePath(policy.PathRule{Path: secret, Access: policy.AccessDeny}, project, filepath.Dir(project), nil)
	if err != nil {
		t.Fatal(err)
	}
	effective, err := policy.Validate([]policy.ResolvedPathRule{resolved}, project, policyPath, nil)
	if err != nil {
		t.Fatal(err)
	}
	logical, err := BuildPlan(bwrap, project, codexHome, effective)
	if err != nil {
		t.Fatal(err)
	}
	complete, err := BuildBubblewrapPlan(logical, codex, project, []string{"/usr/bin/cat", secret}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := Run(complete); err != nil {
		t.Fatalf("production runner: %v", err)
	}
	t.Fatal("production runner returned")
}

func TestBubblewrapDeniedDirectoryChmodCannotRestoreAccess(t *testing.T) {
	if testing.Short() {
		t.Skip("Bubblewrap integration test")
	}
	f := newBubblewrapFixture(t)
	dir := filepath.Join(f.root, "vault")
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	writeFake(t, filepath.Join(dir, "secret"), fakeSecret, 0600)
	before := snapshotTree(t, dir)
	result := runBubblewrap(t, f.plan(t, policy.PathRule{Path: dir, Access: policy.AccessDeny}), "/bin/sh", "-c", "chmod 700 \"$1\" && cat \"$1/secret\"", "sh", dir)
	if result.exit == 0 || strings.Contains(result.stdout+result.stderr, strings.TrimSpace(fakeSecret)) {
		t.Fatalf("denial restored: %#v", result)
	}
	if after := snapshotTree(t, dir); !reflect.DeepEqual(after, before) {
		t.Fatalf("host changed: %#v -> %#v", before, after)
	}
}

func TestBubblewrapReadOnlyIPCObjectIsRejectedWithZeroPlan(t *testing.T) {
	if testing.Short() {
		t.Skip("Bubblewrap integration test")
	}
	if runtime.GOOS != "linux" {
		t.Fatal("Bubblewrap suite requires Linux")
	}
	f := newBubblewrapFixture(t)
	fifo := filepath.Join(f.root, "pipe")
	if output, err := exec.Command("mkfifo", fifo).CombinedOutput(); err != nil {
		t.Fatalf("mkfifo: %v: %s", err, output)
	}
	resolved, err := policy.ResolvePath(policy.PathRule{Path: fifo, Access: policy.AccessReadOnly}, f.project, f.root, nil)
	if err != nil {
		t.Fatal(err)
	}
	effective, err := policy.Validate([]policy.ResolvedPathRule{resolved}, f.project, f.policyPath, nil)
	if err == nil {
		t.Fatal("read-only FIFO validated")
	}
	if effective.Rules() != nil || effective.Warnings() != nil {
		t.Fatalf("nonzero effective policy: %#v", effective)
	}
}
