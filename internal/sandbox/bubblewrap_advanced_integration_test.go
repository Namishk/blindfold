package sandbox

import (
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"time"

	"blindfold/internal/policy"
)

const fakeGitMarker = "BLINDFOLD_FAKE_GIT_MARKER_42"

func buildProbe(t *testing.T, root string) string {
	t.Helper()
	probe := filepath.Join(root, "probe")
	command := exec.Command("go", "build", "-o", probe, "../testhelper/probe")
	command.Env = append(os.Environ(), "GOCACHE=/tmp/codex-go-build")
	if output, err := command.CombinedOutput(); err != nil {
		t.Fatalf("build probe: %v: %s", err, output)
	}
	return probe
}

func compileAdvancedPlan(t *testing.T, f bubblewrapFixture, project, policyPath string, rules []policy.PathRule, implicit []string, gitTargets []GitTarget) Plan {
	t.Helper()
	resolved := make([]policy.ResolvedPathRule, 0, len(rules))
	for _, rule := range rules {
		got, err := policy.ResolvePath(rule, project, f.root, nil)
		if err != nil {
			t.Fatalf("resolve advanced rule %s: %v", rule.Path, err)
		}
		resolved = append(resolved, got)
	}
	effective, err := policy.Validate(resolved, project, policyPath, implicit)
	if err != nil {
		t.Fatalf("validate advanced policy: %v", err)
	}
	logical, err := BuildPlan(f.bwrap, project, f.codexHome, effective)
	if err != nil {
		t.Fatalf("build advanced logical plan: %v", err)
	}
	compiled, err := BuildBubblewrapPlan(logical, f.helper, project, nil, gitTargets)
	if err != nil {
		t.Fatalf("compile advanced plan: %v", err)
	}
	return compiled
}

func TestBubblewrapProcHidesControlledHostProcess(t *testing.T) {
	if testing.Short() {
		t.Skip("Bubblewrap integration test")
	}
	f := newBubblewrapFixture(t)
	hostProcess := exec.Command("/bin/sleep", "30")
	if err := hostProcess.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() {
		if hostProcess.ProcessState == nil {
			if err := hostProcess.Process.Kill(); err != nil && !strings.Contains(err.Error(), "process already finished") {
				t.Errorf("kill controlled host process: %v", err)
			}
			if err := hostProcess.Wait(); err != nil && !strings.Contains(err.Error(), "signal: killed") {
				t.Errorf("reap controlled host process: %v", err)
			}
		}
	}()
	pidPath := filepath.Join("/proc", strconv.Itoa(hostProcess.Process.Pid))
	comm, err := os.ReadFile(filepath.Join(pidPath, "comm"))
	if err != nil || string(comm) != "sleep\n" {
		t.Fatalf("red control /proc metadata = %q, %v", comm, err)
	}
	result := runBubblewrap(t, f.plan(t), "/bin/sh", "-c", "test ! -e \"$1\"; set -- /proc/[0-9]*; test \"$#\" -le 5", "sh", pidPath)
	if result != (commandResult{}) {
		t.Fatalf("private proc result = %#v", result)
	}
}

func TestBubblewrapImplicitControlSocketsAreInaccessible(t *testing.T) {
	if testing.Short() {
		t.Skip("Bubblewrap integration test")
	}
	f := newBubblewrapFixture(t)
	probe := buildProbe(t, f.root)
	controlRoot, err := os.MkdirTemp("/tmp", "blindfold-controls-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := os.RemoveAll(controlRoot); err != nil {
			t.Errorf("remove control socket directory: %v", err)
		}
	})
	kinds := []ControlKind{ControlKindDBus, ControlKindSystemdUser, ControlKindPodman, ControlKindDocker, ControlKindSSHAgent}
	listeners := make([]net.Listener, 0, len(kinds))
	servers := make([]<-chan error, 0, len(kinds))
	candidates := make([]controlCandidate, 0, len(kinds)+1)
	for index, kind := range kinds {
		path := filepath.Join(controlRoot, fmt.Sprintf("control-%d.sock", index))
		listener, err := net.Listen("unix", path)
		if err != nil {
			t.Fatal(err)
		}
		listeners = append(listeners, listener)
		candidates = append(candidates, controlCandidate{kind: kind, path: path})
	}
	candidates = append(candidates, controlCandidate{kind: ControlKindDocker, path: candidates[3].path})
	t.Cleanup(func() {
		for _, listener := range listeners {
			if err := listener.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
				t.Errorf("close control listener: %v", err)
			}
		}
		for _, server := range servers {
			if err := <-server; err != nil {
				t.Errorf("serve control socket: %v", err)
			}
		}
	})
	for _, listener := range listeners {
		servers = append(servers, serveFakeConnections(listener))
	}
	targets, err := discoverHostControls(candidates)
	if err != nil {
		t.Fatal(err)
	}
	implicit := ImplicitControlDenyPaths(targets)
	if len(targets) != len(candidates) || len(implicit) != len(kinds) {
		t.Fatalf("control discovery targets = %#v, implicit = %#v", targets, implicit)
	}
	for _, path := range implicit {
		control := runCommand(t, probe, []string{"unix", path}, nil)
		if control.exit != 0 || control.stdout != "BLINDFOLD_FAKE_ACK" {
			t.Fatalf("socket red control %s = %#v", path, control)
		}
	}
	plan := compileAdvancedPlan(t, f, f.project, f.policyPath, nil, implicit, nil)
	for index, path := range implicit {
		result := runBubblewrap(t, planForRepeatedRun(t, plan, index == len(implicit)-1), probe, "unix", path)
		if result.exit == 0 || result.stdout != "" {
			t.Fatalf("control socket %s accessible: %#v", path, result)
		}
	}
}

func planForRepeatedRun(t *testing.T, plan Plan, isLast bool) Plan {
	t.Helper()
	if isLast {
		return plan
	}
	copyPlan := plan
	copyPlan.ExtraFiles = make([]*os.File, 0, len(plan.ExtraFiles))
	for range plan.ExtraFiles {
		file, err := os.Open("/dev/null")
		if err != nil {
			t.Fatal(err)
		}
		copyPlan.ExtraFiles = append(copyPlan.ExtraFiles, file)
	}
	return copyPlan
}

func serveFakeConnections(listener net.Listener) <-chan error {
	done := make(chan error, 1)
	go func() {
		defer close(done)
		for {
			connection, err := listener.Accept()
			if err != nil {
				if errors.Is(err, net.ErrClosed) {
					done <- nil
					return
				}
				done <- fmt.Errorf("accept fake connection: %w", err)
				return
			}
			if err := connection.SetDeadline(time.Now().Add(2 * time.Second)); err != nil {
				done <- fmt.Errorf("set fake connection deadline: %w", err)
				return
			}
			buffer := make([]byte, len("BLINDFOLD_FAKE_PING"))
			_, readErr := io.ReadFull(connection, buffer)
			if string(buffer) == "BLINDFOLD_FAKE_PING" {
				_, writeErr := connection.Write([]byte("BLINDFOLD_FAKE_ACK"))
				readErr = errors.Join(readErr, writeErr)
			}
			closeErr := connection.Close()
			if err := errors.Join(readErr, closeErr); err != nil {
				done <- fmt.Errorf("exchange fake control message: %w", err)
				return
			}
		}
	}()
	return done
}

func TestBubblewrapSharedNetworkReachesControlledLoopbackServer(t *testing.T) {
	if testing.Short() {
		t.Skip("Bubblewrap integration test")
	}
	f := newBubblewrapFixture(t)
	probe := buildProbe(t, f.root)
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	serverDone := make(chan error, 1)
	t.Cleanup(func() {
		if err := listener.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
			t.Errorf("close network listener: %v", err)
		}
		if err := <-serverDone; err != nil {
			t.Errorf("serve network fixture: %v", err)
		}
	})
	go func() {
		defer close(serverDone)
		for range 2 {
			connection, acceptErr := listener.Accept()
			if acceptErr != nil {
				serverDone <- fmt.Errorf("accept network probe: %w", acceptErr)
				return
			}
			_, writeErr := connection.Write([]byte("BLINDFOLD_FAKE_NETWORK"))
			closeErr := connection.Close()
			if err := errors.Join(writeErr, closeErr); err != nil {
				serverDone <- fmt.Errorf("respond to network probe: %w", err)
				return
			}
		}
		serverDone <- nil
	}()
	control := runCommand(t, probe, []string{"tcp", listener.Addr().String()}, nil)
	if control != (commandResult{stdout: "BLINDFOLD_FAKE_NETWORK"}) {
		t.Fatalf("network red control = %#v", control)
	}
	result := runBubblewrap(t, f.plan(t), probe, "tcp", listener.Addr().String())
	if result != control {
		t.Fatalf("sandbox network = %#v, want %#v", result, control)
	}
}

func gitCommand(t *testing.T, directory string, args ...string) commandResult {
	t.Helper()
	git := requireGit(t)
	return runCommand(t, git, append([]string{"-c", "user.name=Blindfold Test", "-c", "user.email=blindfold@example.invalid", "-C", directory}, args...), nil)
}

func requireGit(t *testing.T) string {
	t.Helper()
	git, err := exec.LookPath("git")
	if err != nil {
		t.Fatalf("Git integration prerequisite: %v", err)
	}
	git, err = filepath.EvalSymlinks(git)
	if err != nil {
		t.Fatal(err)
	}
	return git
}

func initializeGitRepository(t *testing.T, project string) (string, string) {
	t.Helper()
	if result := gitCommand(t, project, "init"); result.exit != 0 {
		t.Fatalf("git init = %#v", result)
	}
	writeFake(t, filepath.Join(project, "marker.txt"), fakeGitMarker+"\n", 0600)
	if result := gitCommand(t, project, "add", "marker.txt"); result.exit != 0 {
		t.Fatalf("git add = %#v", result)
	}
	if result := gitCommand(t, project, "commit", "-m", fakeGitMarker); result.exit != 0 {
		t.Fatalf("git commit = %#v", result)
	}
	commit := strings.TrimSpace(gitCommand(t, project, "rev-parse", "HEAD").stdout)
	blob := strings.TrimSpace(gitCommand(t, project, "rev-parse", "HEAD:marker.txt").stdout)
	return commit, blob
}

func looseObjectPath(gitDirectory, object string) string {
	return filepath.Join(gitDirectory, "objects", object[:2], object[2:])
}

func assertGitResultContainsMarker(t *testing.T, result commandResult) {
	t.Helper()
	if result.exit != 0 || !strings.Contains(result.stdout, fakeGitMarker) {
		t.Fatalf("Git red control = %#v", result)
	}
}

func TestBubblewrapNormalGitDeniedBlocksHistoryAndDirectObjects(t *testing.T) {
	if testing.Short() {
		t.Skip("Bubblewrap integration test")
	}
	f := newBubblewrapFixture(t)
	probe := buildProbe(t, f.root)
	commit, blob := initializeGitRepository(t, f.project)
	git := requireGit(t)
	objectPath := looseObjectPath(filepath.Join(f.project, ".git"), blob)
	assertGitResultContainsMarker(t, gitCommand(t, f.project, "log", "-1", "--format=%B"))
	assertGitResultContainsMarker(t, gitCommand(t, f.project, "show", commit+":marker.txt"))
	assertGitResultContainsMarker(t, runCommand(t, probe, []string{"zlib", objectPath}, nil))
	metadata, err := DiscoverGitMetadata(f.project, GitModeDenied)
	if err != nil || metadata.RootKind != GitRootDirectory || len(metadata.ExternalTargets) != 0 {
		t.Fatalf("normal denied Git metadata = %#v, %v", metadata, err)
	}
	before := snapshotTree(t, filepath.Join(f.project, ".git"))
	attacks := []struct {
		name    string
		payload []string
	}{
		{name: "log", payload: []string{"/usr/bin/env", "GIT_CEILING_DIRECTORIES=" + filepath.Dir(f.project), git, "-C", f.project, "log", "-1", "--format=%B"}},
		{name: "show", payload: []string{"/usr/bin/env", "GIT_CEILING_DIRECTORIES=" + filepath.Dir(f.project), git, "-C", f.project, "show", commit + ":marker.txt"}},
		{name: "direct-object", payload: []string{probe, "zlib", objectPath}},
	}
	for _, attack := range attacks {
		t.Run(attack.name, func(t *testing.T) {
			plan := compileAdvancedPlan(t, f, f.project, f.policyPath, []policy.PathRule{{Path: ".git", Access: policy.AccessDeny}}, nil, nil)
			result := runBubblewrap(t, plan, attack.payload...)
			if result.exit == 0 || strings.Contains(result.stdout+result.stderr, fakeGitMarker) {
				t.Fatalf("denied Git attack escaped: %#v", result)
			}
		})
	}
	if after := snapshotTree(t, filepath.Join(f.project, ".git")); !reflect.DeepEqual(after, before) {
		t.Fatalf("denied normal Git metadata changed")
	}
}

func TestBubblewrapNormalGitAllowedPreservesOperations(t *testing.T) {
	if testing.Short() {
		t.Skip("Bubblewrap integration test")
	}
	f := newBubblewrapFixture(t)
	commit, _ := initializeGitRepository(t, f.project)
	git := requireGit(t)
	metadata, err := DiscoverGitMetadata(f.project, GitModeAllowed)
	if err != nil || metadata.RootKind != GitRootDirectory || len(metadata.ExternalTargets) != 0 {
		t.Fatalf("normal allowed Git metadata = %#v, %v", metadata, err)
	}
	checks := []struct {
		name, marker string
		args         []string
	}{
		{name: "status", marker: "working tree clean", args: []string{"status", "--porcelain=v1"}},
		{name: "log", marker: fakeGitMarker, args: []string{"log", "-1", "--format=%B"}},
		{name: "show", marker: fakeGitMarker, args: []string{"show", commit + ":marker.txt"}},
	}
	for _, check := range checks {
		t.Run(check.name, func(t *testing.T) {
			result := runBubblewrap(t, f.plan(t), append([]string{git, "-C", f.project}, check.args...)...)
			if result.exit != 0 || (check.marker != "working tree clean" && !strings.Contains(result.stdout, check.marker)) {
				t.Fatalf("allowed Git %s = %#v", check.name, result)
			}
		})
	}
	result := runBubblewrap(t, f.plan(t), git, "-C", f.project, "config", "--local", "blindfold.marker", "allowed")
	if result.exit != 0 {
		t.Fatalf("allowed Git metadata write = %#v", result)
	}
	if got := strings.TrimSpace(gitCommand(t, f.project, "config", "--local", "blindfold.marker").stdout); got != "allowed" {
		t.Fatalf("host Git config marker = %q", got)
	}
}

func TestBubblewrapLinkedWorktreeAllowedAndDeniedMetadata(t *testing.T) {
	if testing.Short() {
		t.Skip("Bubblewrap integration test")
	}
	f := newBubblewrapFixture(t)
	rootRepository := filepath.Join(f.root, "root-repository")
	worktree := filepath.Join(f.root, "linked-worktree")
	if err := os.Mkdir(rootRepository, 0700); err != nil {
		t.Fatal(err)
	}
	commit, blob := initializeGitRepository(t, rootRepository)
	if result := gitCommand(t, rootRepository, "worktree", "add", "-b", "linked-test", worktree); result.exit != 0 {
		t.Fatalf("create linked worktree = %#v", result)
	}
	worktreePolicy := filepath.Join(worktree, ".blindfold.toml")
	writeFake(t, worktreePolicy, "version = 1\n", 0600)
	git := requireGit(t)
	probe := buildProbe(t, f.root)

	allowed, err := DiscoverGitMetadata(worktree, GitModeAllowed)
	if err != nil || allowed.RootKind != GitRootFile || len(allowed.ExternalTargets) != 2 {
		t.Fatalf("allowed linked metadata = %#v, %v", allowed, err)
	}
	for _, target := range allowed.ExternalTargets {
		if target.Disposition != GitTargetDispositionWritable {
			t.Fatalf("allowed target = %#v", target)
		}
	}
	allowedPlan := compileAdvancedPlan(t, f, worktree, worktreePolicy, nil, nil, allowed.ExternalTargets)
	for _, target := range allowed.ExternalTargets {
		count := 0
		for _, mount := range allowedPlan.Mounts {
			if mount.TargetPath == target.Path && mount.Operation == MountGitExternalReadWrite {
				count++
			}
		}
		if count != 1 {
			t.Fatalf("allowed external target compiled %d times: %s", count, target.Path)
		}
	}
	allowedResult := runBubblewrap(t, allowedPlan, "/bin/sh", "-c", "\"$1\" -C \"$2\" status --porcelain=v1 && \"$1\" -C \"$2\" log -1 --format=%B && \"$1\" -C \"$2\" update-ref refs/heads/blindfold-write HEAD", "sh", git, worktree)
	if allowedResult.exit != 0 || !strings.Contains(allowedResult.stdout, fakeGitMarker) {
		t.Fatalf("allowed linked operations = %#v", allowedResult)
	}
	if result := gitCommand(t, rootRepository, "show-ref", "--verify", "refs/heads/blindfold-write"); result.exit != 0 {
		t.Fatalf("host did not observe linked metadata write: %#v", result)
	}

	denied, err := DiscoverGitMetadata(worktree, GitModeDenied)
	if err != nil || denied.RootKind != GitRootFile || len(denied.ExternalTargets) != 2 {
		t.Fatalf("denied linked metadata = %#v, %v", denied, err)
	}
	for index := range denied.ExternalTargets {
		if denied.ExternalTargets[index].Path != allowed.ExternalTargets[index].Path || denied.ExternalTargets[index].Disposition != GitTargetDispositionDeny {
			t.Fatalf("denied target %d = %#v", index, denied.ExternalTargets[index])
		}
	}
	visibleControl := runCommand(t, "/usr/bin/cat", []string{filepath.Join(worktree, ".git")}, nil)
	if visibleControl.exit != 0 || !strings.Contains(visibleControl.stdout, "gitdir:") {
		t.Fatalf("visible Git-file red control = %#v", visibleControl)
	}
	gitDirectory := denied.GitDirectory
	externalControl := runCommand(t, "/usr/bin/cat", []string{filepath.Join(gitDirectory, "HEAD")}, nil)
	if externalControl.exit != 0 || strings.TrimSpace(externalControl.stdout) == "" {
		t.Fatalf("external gitdir red control = %#v", externalControl)
	}
	objectPath := looseObjectPath(denied.CommonDirectory, blob)
	assertGitResultContainsMarker(t, runCommand(t, probe, []string{"zlib", objectPath}, nil))
	assertGitResultContainsMarker(t, gitCommand(t, worktree, "log", "-1", "--format=%B"))
	assertGitResultContainsMarker(t, gitCommand(t, worktree, "show", commit+":marker.txt"))
	weakenedPlan := compileAdvancedPlan(t, f, worktree, worktreePolicy, []policy.PathRule{{Path: ".git", Access: policy.AccessDeny}}, nil, nil)
	weakenedResult := runBubblewrap(t, weakenedPlan, probe, "zlib", objectPath)
	if weakenedResult.exit != 0 || !strings.Contains(weakenedResult.stdout, fakeGitMarker) {
		t.Fatalf("omitting external linked-worktree denies did not make the test red: %#v", weakenedResult)
	}
	before := snapshotTree(t, denied.CommonDirectory)
	implicit := make([]string, 0, len(denied.ExternalTargets))
	for _, target := range denied.ExternalTargets {
		implicit = append(implicit, target.Path)
	}
	attacks := [][]string{
		{"/usr/bin/cat", filepath.Join(worktree, ".git")},
		{"/usr/bin/cat", filepath.Join(gitDirectory, "HEAD")},
		{probe, "zlib", objectPath},
		{git, "-C", worktree, "log", "-1", "--format=%B"},
		{git, "-C", worktree, "show", commit + ":marker.txt"},
	}
	for _, attack := range attacks {
		plan := compileAdvancedPlan(t, f, worktree, worktreePolicy, []policy.PathRule{{Path: ".git", Access: policy.AccessDeny}}, implicit, nil)
		for _, target := range denied.ExternalTargets {
			count := 0
			isCovered := false
			for _, mount := range plan.Mounts {
				if mount.TargetPath == target.Path {
					count++
				}
				if mount.Operation == MountDenyDirectory && isPathWithin(mount.TargetPath, target.Path) {
					isCovered = true
				}
			}
			if count > 1 || !isCovered {
				t.Fatalf("denied external target compiled %d times, covered=%t: %s", count, isCovered, target.Path)
			}
		}
		result := runBubblewrap(t, plan, attack...)
		if result.exit == 0 || strings.Contains(result.stdout+result.stderr, fakeGitMarker) {
			t.Fatalf("linked denied attack escaped: args=%#v result=%#v", attack, result)
		}
	}
	if after := snapshotTree(t, denied.CommonDirectory); !reflect.DeepEqual(after, before) {
		t.Fatalf("linked denied metadata changed")
	}
}
