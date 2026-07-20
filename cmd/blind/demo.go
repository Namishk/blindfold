package main

import (
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"blindfold/internal/sandbox"
)

const (
	demoToken       = "BLINDFOLD_DEMO_TOKEN=NOT_A_REAL_TOKEN\n"
	demoRecord      = "{\"customer\":\"FAKE-CUSTOMER-000\",\"record\":\"NOT-REAL-DATA\"}\n"
	demoReference   = "reference material remains unchanged\n"
	demoProjectEdit = "written inside Blindfold\n"
	demoCacheEdit   = "cached inside Blindfold\n"
)

type demoFixture struct {
	root, project, state, cache, policyPath, executable string
}

func runDemo(args []string, stdin io.Reader, stdout, stderr io.Writer) error {
	agent, err := parseDemoAgent(args)
	if err != nil {
		return usageError(err)
	}
	fixture, err := createDemoFixture()
	if err != nil {
		return launchError(err)
	}
	defer func() {
		if removeErr := os.RemoveAll(fixture.root); removeErr != nil {
			fmt.Fprintf(stderr, "blind: warning: remove demo directory %s: %v\n", fixture.root, removeErr)
		}
	}()

	fmt.Fprintf(stdout, "Created disposable demo at %s\n", fixture.project)
	fmt.Fprintln(stdout, "Verifying policy enforcement inside Blindfold...")
	if err := executeDemoSandbox(fixture, stdin, stdout, stderr); err != nil {
		return launchError(err)
	}
	if err := verifyDemoHost(fixture); err != nil {
		return launchError(err)
	}
	if agent != "" {
		fmt.Fprintf(stdout, "Opening %s in the verified demo. Exit the agent to clean up.\n", agent)
		if err := executeDemoAgent(fixture, agent, stdin, stdout, stderr); err != nil {
			return launchError(err)
		}
	}
	fmt.Fprintf(stdout, "Removed disposable demo at %s\n", fixture.project)
	return nil
}

func parseDemoAgent(args []string) (string, error) {
	if len(args) == 0 {
		return "", nil
	}
	if len(args) != 1 {
		return "", fmt.Errorf("demo accepts at most one agent option")
	}
	switch args[0] {
	case "--codex", "--claude", "--opencode":
		return args[0][2:], nil
	default:
		return "", fmt.Errorf("demo agent must be --codex, --claude, or --opencode")
	}
}

func createDemoFixture() (demoFixture, error) {
	root, err := os.MkdirTemp("", "blindfold-demo-")
	if err != nil {
		return demoFixture{}, fmt.Errorf("create demo directory: %w", err)
	}
	fixture := demoFixture{
		root:       root,
		project:    filepath.Join(root, "project"),
		state:      filepath.Join(root, "state"),
		cache:      filepath.Join(root, "external-cache"),
		policyPath: filepath.Join(root, "project", ".blindfold.toml"),
	}
	cleanup := func(cause error) (demoFixture, error) {
		return demoFixture{}, errors.Join(cause, os.RemoveAll(root))
	}
	for _, directory := range []string{fixture.project, fixture.state, fixture.cache, filepath.Join(fixture.project, "secrets"), filepath.Join(fixture.project, "reference"), filepath.Join(fixture.project, "workspace"), filepath.Join(fixture.project, ".git")} {
		if err := os.Mkdir(directory, 0700); err != nil {
			return cleanup(fmt.Errorf("create demo directory %s: %w", directory, err))
		}
	}
	files := map[string]string{
		filepath.Join(fixture.project, ".env"):                   demoToken,
		filepath.Join(fixture.project, "secrets", "record.json"): demoRecord,
		filepath.Join(fixture.project, "reference", "guide.txt"): demoReference,
		filepath.Join(fixture.project, "workspace", "input.txt"): "writable project input\n",
		filepath.Join(fixture.project, ".git", "HEAD"):           "ref: refs/heads/main\n",
		fixture.policyPath: demoPolicy,
	}
	for path, content := range files {
		if err := os.WriteFile(path, []byte(content), 0600); err != nil {
			return cleanup(fmt.Errorf("write demo file %s: %w", path, err))
		}
	}
	executable, err := os.Executable()
	if err != nil {
		return cleanup(fmt.Errorf("find blind executable: %w", err))
	}
	executable, err = filepath.EvalSymlinks(executable)
	if err != nil {
		return cleanup(fmt.Errorf("resolve blind executable: %w", err))
	}
	fixture.executable = filepath.Join(fixture.project, ".blindfold-demo-agent")
	if err := copyDemoExecutable(executable, fixture.executable); err != nil {
		return cleanup(err)
	}
	return fixture, nil
}

func copyDemoExecutable(source, destination string) error {
	input, err := os.Open(source)
	if err != nil {
		return fmt.Errorf("open blind executable: %w", err)
	}
	output, err := os.OpenFile(destination, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0700)
	if err != nil {
		closeErr := input.Close()
		if closeErr != nil {
			closeErr = fmt.Errorf("close blind executable: %w", closeErr)
		}
		return errors.Join(fmt.Errorf("create demo executable: %w", err), closeErr)
	}
	_, copyErr := io.Copy(output, input)
	if copyErr != nil {
		copyErr = fmt.Errorf("copy blind executable: %w", copyErr)
	}
	outputCloseErr := output.Close()
	if outputCloseErr != nil {
		outputCloseErr = fmt.Errorf("close demo executable: %w", outputCloseErr)
	}
	inputCloseErr := input.Close()
	if inputCloseErr != nil {
		inputCloseErr = fmt.Errorf("close blind executable: %w", inputCloseErr)
	}
	return errors.Join(copyErr, outputCloseErr, inputCloseErr)
}

const demoPolicy = `version = 1

[settings]
network = "isolated"
git_history = "hidden"

[[paths]]
path = ".env"
access = "deny"

[[paths]]
path = "secrets"
access = "deny"

[[paths]]
path = "reference"
access = "read-only"

[[paths]]
path = "workspace"
access = "read-write"

[[paths]]
path = "$BLINDFOLD_DEMO_CACHE"
access = "read-write"
`

func executeDemoSandbox(fixture demoFixture, stdin io.Reader, stdout, stderr io.Writer) (returnErr error) {
	previousCache, hadCache := os.LookupEnv("BLINDFOLD_DEMO_CACHE")
	previousHostNet, hadHostNet := os.LookupEnv("BLINDFOLD_DEMO_HOST_NET")
	defer func() {
		returnErr = errors.Join(returnErr,
			restoreEnvironment("BLINDFOLD_DEMO_CACHE", previousCache, hadCache),
			restoreEnvironment("BLINDFOLD_DEMO_HOST_NET", previousHostNet, hadHostNet),
		)
	}()
	if err := os.Setenv("BLINDFOLD_DEMO_CACHE", fixture.cache); err != nil {
		return fmt.Errorf("set demo cache: %w", err)
	}
	hostNetwork, err := os.Readlink("/proc/self/ns/net")
	if err != nil {
		return fmt.Errorf("inspect host network namespace: %w", err)
	}
	if err := os.Setenv("BLINDFOLD_DEMO_HOST_NET", hostNetwork); err != nil {
		return fmt.Errorf("set host network namespace: %w", err)
	}

	dependencies := productionDependencies()
	dependencies.getwd = func() (string, error) { return fixture.project, nil }
	dependencies.checkPreflight = func() (sandbox.PreflightResult, error) {
		bubblewrap, err := sandbox.CheckBubblewrapPreflight()
		if err != nil {
			return sandbox.PreflightResult{}, err
		}
		return sandbox.PreflightResult{BubblewrapExecutable: bubblewrap, AgentExecutable: fixture.executable, AgentState: fixture.state}, nil
	}
	dependencies.validateArgs = func(args []string, _, _ string) ([]string, error) { return args, nil }
	dependencies.buildBubblewrap = func(logical sandbox.Plan, executable, workingDirectory string, args []string, gitTargets []sandbox.GitTarget) (sandbox.Plan, error) {
		return sandbox.BuildAgentBubblewrapPlan(logical, executable, workingDirectory, nil, args, gitTargets)
	}
	compiled, err := compileCodexPlan([]string{"__demo-verify"}, dependencies, dependencies.checkPreflight)
	if err != nil {
		return err
	}
	return executeDemoPlan(compiled.plan, stdin, stdout, stderr)
}

func executeDemoPlan(plan sandbox.Plan, stdin io.Reader, stdout, stderr io.Writer) error {
	command := exec.Command(plan.Executable, plan.Args...)
	command.Stdin = stdin
	command.Stdout = stdout
	command.Stderr = stderr
	command.ExtraFiles = plan.ExtraFiles
	runErr := command.Run()
	closeErr := closePlanDescriptors(plan, nil)
	if runErr != nil {
		runErr = fmt.Errorf("run demo sandbox: %w", runErr)
	}
	return errors.Join(runErr, closeErr)
}

func restoreEnvironment(name, value string, wasSet bool) error {
	if wasSet {
		if err := os.Setenv(name, value); err != nil {
			return fmt.Errorf("restore environment variable %s: %w", name, err)
		}
		return nil
	}
	if err := os.Unsetenv(name); err != nil {
		return fmt.Errorf("clear environment variable %s: %w", name, err)
	}
	return nil
}

func verifyDemoSandbox(stdout io.Writer) error {
	checks := []struct {
		label string
		check func() error
	}{
		{"deny blocks file and directory reads and writes", verifyDemoDenied},
		{"read-only content is readable but immutable", verifyDemoReadOnly},
		{"read-write project content is writable", verifyDemoProjectWrite},
		{"external read-write cache is writable", verifyDemoCacheWrite},
		{"isolated network uses a private namespace", verifyDemoNetwork},
		{"hidden Git metadata is inaccessible", func() error { return expectReadFailure(filepath.Join(".git", "HEAD")) }},
		{"active policy is immutable", func() error { return expectWriteFailure(".blindfold.toml") }},
	}
	for _, check := range checks {
		if err := check.check(); err != nil {
			return fmt.Errorf("%s: %w", check.label, err)
		}
		fmt.Fprintf(stdout, "PASS %s\n", check.label)
	}
	fmt.Fprintln(stdout, "All Blindfold demo checks passed.")
	return nil
}

func verifyDemoDenied() error {
	if err := expectReadFailure(".env"); err != nil {
		return err
	}
	if err := expectReadFailure(filepath.Join("secrets", "record.json")); err != nil {
		return err
	}
	return expectWriteFailure(".env")
}

func verifyDemoReadOnly() error {
	content, err := os.ReadFile(filepath.Join("reference", "guide.txt"))
	if err != nil || string(content) != demoReference {
		return fmt.Errorf("read reference: %w", err)
	}
	return expectWriteFailure(filepath.Join("reference", "guide.txt"))
}

func verifyDemoProjectWrite() error {
	return os.WriteFile(filepath.Join("workspace", "result.txt"), []byte(demoProjectEdit), 0600)
}

func verifyDemoCacheWrite() error {
	return os.WriteFile(filepath.Join(os.Getenv("BLINDFOLD_DEMO_CACHE"), "result.txt"), []byte(demoCacheEdit), 0600)
}

func verifyDemoNetwork() error {
	network, err := os.Readlink("/proc/self/ns/net")
	if err != nil {
		return err
	}
	if network == os.Getenv("BLINDFOLD_DEMO_HOST_NET") {
		return fmt.Errorf("host network namespace is shared")
	}
	return nil
}

func expectReadFailure(path string) error {
	if _, err := os.ReadFile(path); err == nil {
		return fmt.Errorf("%s was readable", path)
	}
	return nil
}

func expectWriteFailure(path string) error {
	if err := os.WriteFile(path, []byte("replaced\n"), 0600); err == nil {
		return fmt.Errorf("%s was writable", path)
	}
	return nil
}

func verifyDemoHost(fixture demoFixture) error {
	expected := map[string]string{
		filepath.Join(fixture.project, ".env"):                    demoToken,
		filepath.Join(fixture.project, "secrets", "record.json"):  demoRecord,
		filepath.Join(fixture.project, "reference", "guide.txt"):  demoReference,
		filepath.Join(fixture.project, "workspace", "result.txt"): demoProjectEdit,
		filepath.Join(fixture.cache, "result.txt"):                demoCacheEdit,
	}
	for path, want := range expected {
		content, err := os.ReadFile(path)
		if err != nil {
			return fmt.Errorf("verify host file %s: %w", path, err)
		}
		if string(content) != want {
			return fmt.Errorf("verify host file %s: content changed unexpectedly", path)
		}
	}
	return nil
}

func executeDemoAgent(fixture demoFixture, agent string, stdin io.Reader, stdout, stderr io.Writer) error {
	command := exec.Command(fixture.executable, agent)
	command.Dir = fixture.project
	command.Env = environmentWith("BLINDFOLD_DEMO_CACHE", fixture.cache)
	command.Stdin = stdin
	command.Stdout = stdout
	command.Stderr = stderr
	if err := command.Run(); err != nil {
		return fmt.Errorf("run %s in demo: %w", agent, err)
	}
	return nil
}

func environmentWith(name, value string) []string {
	prefix := name + "="
	environment := make([]string, 0, len(os.Environ())+1)
	for _, entry := range os.Environ() {
		if !strings.HasPrefix(entry, prefix) {
			environment = append(environment, entry)
		}
	}
	return append(environment, prefix+value)
}
