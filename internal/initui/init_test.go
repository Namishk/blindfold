package initui

import (
	"bytes"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"blindfold/internal/policy"
)

type processCall struct {
	name  string
	args  []string
	input []byte
}

type fakeProcess struct {
	paths   map[string]string
	outputs [][]byte
	errors  []error
	calls   []processCall
}

type fakeExitError int

func (err fakeExitError) Error() string { return "exit" }
func (err fakeExitError) ExitCode() int { return int(err) }

func (fake *fakeProcess) LookPath(name string) (string, error) {
	path, ok := fake.paths[name]
	if !ok {
		return "", errors.New("not found")
	}
	return path, nil
}

func (fake *fakeProcess) Run(name string, args []string, input []byte) ([]byte, error) {
	fake.calls = append(fake.calls, processCall{name: name, args: append([]string(nil), args...), input: append([]byte(nil), input...)})
	index := len(fake.calls) - 1
	return fake.outputs[index], fake.errors[index]
}

func TestInitPicksRootAndImmediateChildrenWithExactNULArguments(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "secret file"), []byte("do not read"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(root, "fixtures"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "fixtures", "answer\nkey"), []byte("do not read"), 0o600); err != nil {
		t.Fatal(err)
	}
	fake := &fakeProcess{
		paths: map[string]string{"fd": "/usr/bin/fd", "fzf": "/usr/bin/fzf"},
		outputs: [][]byte{
			[]byte("./secret file\x00./fixtures\x00"), []byte("./secret file\x00./fixtures\x00"),
			[]byte("./answer\nkey\x00"), []byte("./answer\nkey\x00"),
		},
		errors: make([]error, 4),
	}
	if err := run(root, strings.NewReader(""), &bytes.Buffer{}, &bytes.Buffer{}, fake); err != nil {
		t.Fatal(err)
	}
	wantCalls := []processCall{
		{name: "/usr/bin/fd", args: []string{"--hidden", "--no-ignore", "--max-depth", "1", "--exclude", ".git", "--print0", ".", root}},
		{name: "/usr/bin/fzf", args: []string{"--read0", "--print0", "--multi"}, input: []byte("./secret file\x00./fixtures\x00")},
		{name: "/usr/bin/fd", args: []string{"--hidden", "--no-ignore", "--max-depth", "1", "--exclude", ".git", "--print0", ".", filepath.Join(root, "fixtures")}},
		{name: "/usr/bin/fzf", args: []string{"--read0", "--print0", "--multi"}, input: []byte("./answer\nkey\x00")},
	}
	if !reflect.DeepEqual(fake.calls, wantCalls) {
		t.Fatalf("calls = %#v, want %#v", fake.calls, wantCalls)
	}
	policyPath := filepath.Join(root, policyName)
	contents, err := os.ReadFile(policyPath)
	if err != nil {
		t.Fatal(err)
	}
	const want = "version = 1\n\n[settings]\nnetwork = \"shared\"\ngit_history = \"visible\"\n\n[[paths]]\npath = \"fixtures/answer\\nkey\"\naccess = \"deny\"\n\n[[paths]]\npath = \"secret file\"\naccess = \"deny\"\n"
	if string(contents) != want {
		t.Fatalf("policy = %q, want %q", contents, want)
	}
	info, err := os.Stat(policyPath)
	if err != nil || info.Mode().Perm() != 0o644 {
		t.Fatalf("mode = %v, error = %v", info.Mode().Perm(), err)
	}
}

func TestInitUsesDebianFdfindExecutable(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "secret"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	fake := &fakeProcess{
		paths:   map[string]string{"fdfind": "/usr/bin/fdfind", "fzf": "/usr/bin/fzf"},
		outputs: [][]byte{[]byte("secret\x00"), []byte("secret\x00")},
		errors:  make([]error, 2),
	}
	if err := run(root, strings.NewReader(""), &bytes.Buffer{}, &bytes.Buffer{}, fake); err != nil {
		t.Fatal(err)
	}
	if fake.calls[0].name != "/usr/bin/fdfind" {
		t.Fatalf("enumerator = %q, want /usr/bin/fdfind", fake.calls[0].name)
	}
}

func TestInitOffersEnvProtectionBeforePathSelection(t *testing.T) {
	for _, test := range []struct {
		name      string
		decision  string
		wantPaths []string
	}{
		{name: "yes", decision: "1\n", wantPaths: []string{".env", "visible"}},
		{name: "no", decision: "2\n", wantPaths: []string{"visible"}},
	} {
		t.Run(test.name, func(t *testing.T) {
			root := t.TempDir()
			if err := os.WriteFile(filepath.Join(root, ".env"), []byte("secret"), 0o600); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(root, "visible"), nil, 0o600); err != nil {
				t.Fatal(err)
			}
			fake := &fakeProcess{
				paths:   map[string]string{"fd": "/fd", "fzf": "/fzf"},
				outputs: [][]byte{[]byte("visible\x00"), []byte("visible\x00")},
				errors:  make([]error, 2),
			}
			var output bytes.Buffer
			if err := run(root, strings.NewReader(test.decision), &output, &bytes.Buffer{}, fake); err != nil {
				t.Fatal(err)
			}
			loaded, err := policy.Load(filepath.Join(root, policyName))
			if err != nil {
				t.Fatal(err)
			}
			paths := make([]string, len(loaded.Paths))
			for index, rule := range loaded.Paths {
				paths[index] = rule.Path
			}
			if !reflect.DeepEqual(paths, test.wantPaths) {
				t.Fatalf("paths = %#v, want %#v", paths, test.wantPaths)
			}
			if !strings.Contains(output.String(), "Step 1/5: Protect .env?") {
				t.Fatalf("output = %q, want .env step", output.String())
			}
		})
	}
}

func TestInitImportsGitignoredPathsAccordingToChoice(t *testing.T) {
	for _, test := range []struct {
		name          string
		decision      string
		customOutput  []byte
		wantPaths     []string
		wantCallCount int
	}{
		{name: "all", decision: "1\n", wantPaths: []string{"cache", "visible"}, wantCallCount: 4},
		{name: "custom", decision: "2\n", customOutput: []byte("cache/token\x00"), wantPaths: []string{"cache/token", "visible"}, wantCallCount: 5},
		{name: "manual", decision: "3\n", wantPaths: []string{"visible"}, wantCallCount: 4},
	} {
		t.Run(test.name, func(t *testing.T) {
			root := t.TempDir()
			if err := os.WriteFile(filepath.Join(root, ".gitignore"), []byte("cache/\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			if err := os.Mkdir(filepath.Join(root, "cache"), 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(root, "cache", "token"), nil, 0o600); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(root, "visible"), nil, 0o600); err != nil {
				t.Fatal(err)
			}
			outputs := [][]byte{
				[]byte(filepath.Join(root, "cache") + "/\x00" + filepath.Join(root, "cache", "token") + "\x00"),
				[]byte(filepath.Join(root, "cache") + "/\x00" + filepath.Join(root, "cache", "token") + "\x00"),
			}
			if test.customOutput != nil {
				outputs = append(outputs, test.customOutput)
			}
			outputs = append(outputs, []byte("visible\x00"), []byte("visible\x00"))
			fake := &fakeProcess{
				paths:   map[string]string{"fd": "/fd", "fzf": "/fzf", "git": "/git"},
				outputs: outputs,
				errors:  make([]error, len(outputs)),
			}
			var output bytes.Buffer
			if err := run(root, strings.NewReader(test.decision), &output, &bytes.Buffer{}, fake); err != nil {
				t.Fatal(err)
			}
			loaded, err := policy.Load(filepath.Join(root, policyName))
			if err != nil {
				t.Fatal(err)
			}
			paths := make([]string, len(loaded.Paths))
			for index, rule := range loaded.Paths {
				paths[index] = rule.Path
			}
			if !reflect.DeepEqual(paths, test.wantPaths) {
				t.Fatalf("paths = %#v, want %#v", paths, test.wantPaths)
			}
			if len(fake.calls) != test.wantCallCount {
				t.Fatalf("process calls = %d, want %d", len(fake.calls), test.wantCallCount)
			}
			if !strings.Contains(output.String(), "Step 2/5: Protect paths matched by .gitignore?") {
				t.Fatalf("output = %q, want .gitignore step", output.String())
			}
		})
	}
}

func TestInitCompactsChildrenCoveredBySelectedDirectory(t *testing.T) {
	root := t.TempDir()
	if err := os.Mkdir(filepath.Join(root, "private"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "private", "token"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	paths, err := compactDeniedPaths(root, []string{"private", "private/token"})
	if err != nil || !reflect.DeepEqual(paths, []string{"private"}) {
		t.Fatalf("paths = %#v, error = %v", paths, err)
	}
}

func TestCreatePolicyPreservesSelectedAccessLevels(t *testing.T) {
	destination := filepath.Join(t.TempDir(), policyName)
	rules := []policy.PathRule{
		{Path: "private", Access: policy.AccessDeny},
		{Path: "reference", Access: policy.AccessReadOnly},
		{Path: "cache", Access: policy.AccessReadWrite},
	}
	if err := createPolicyRules(destination, rules, os.Link); err != nil {
		t.Fatal(err)
	}
	loaded, err := policy.Load(destination)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(loaded.Paths, rules) {
		t.Fatalf("rules = %#v, want %#v", loaded.Paths, rules)
	}
}

func TestInitCancellationCreatesNoPolicy(t *testing.T) {
	root := t.TempDir()
	fake := &fakeProcess{paths: map[string]string{"fd": "/fd", "fzf": "/fzf"}, outputs: [][]byte{nil, nil}, errors: make([]error, 2)}
	err := run(root, strings.NewReader(""), &bytes.Buffer{}, &bytes.Buffer{}, fake)
	if !errors.Is(err, ErrCancelled) {
		t.Fatalf("error = %v, want cancellation", err)
	}
	if _, err := os.Stat(filepath.Join(root, policyName)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("policy stat error = %v, want not exist", err)
	}
}

func TestInitFzfCancellationExitCreatesNoPolicy(t *testing.T) {
	for _, exitCode := range []int{1, 130} {
		t.Run(string(rune(exitCode)), func(t *testing.T) {
			root := t.TempDir()
			fake := &fakeProcess{
				paths:   map[string]string{"fd": "/fd", "fzf": "/fzf"},
				outputs: [][]byte{[]byte("secret\x00"), nil},
				errors:  []error{nil, fakeExitError(exitCode)},
			}
			err := run(root, strings.NewReader(""), &bytes.Buffer{}, &bytes.Buffer{}, fake)
			if !errors.Is(err, ErrCancelled) {
				t.Fatalf("error = %v, want cancellation", err)
			}
			if _, err := os.Lstat(filepath.Join(root, policyName)); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("policy stat error = %v, want not exist", err)
			}
		})
	}
}

func TestInitNestedFzfCancellationCreatesNoPolicy(t *testing.T) {
	for _, exitCode := range []int{1, 130} {
		t.Run(string(rune(exitCode)), func(t *testing.T) {
			root := t.TempDir()
			if err := os.Mkdir(filepath.Join(root, "fixtures"), 0o755); err != nil {
				t.Fatal(err)
			}
			fake := &fakeProcess{
				paths: map[string]string{"fd": "/fd", "fzf": "/fzf"},
				outputs: [][]byte{
					[]byte("fixtures\x00"), []byte("fixtures\x00"),
					[]byte("child\x00"), nil,
				},
				errors: []error{nil, nil, nil, fakeExitError(exitCode)},
			}
			err := run(root, strings.NewReader(""), &bytes.Buffer{}, &bytes.Buffer{}, fake)
			if !errors.Is(err, ErrCancelled) {
				t.Fatalf("error = %v, want cancellation", err)
			}
			if _, err := os.Lstat(filepath.Join(root, policyName)); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("policy stat error = %v, want not exist", err)
			}
		})
	}
}

func TestInitSuccessfulEmptyNestedSelectionDeniesParent(t *testing.T) {
	root := t.TempDir()
	if err := os.Mkdir(filepath.Join(root, "fixtures"), 0o755); err != nil {
		t.Fatal(err)
	}
	fake := &fakeProcess{
		paths:   map[string]string{"fd": "/fd", "fzf": "/fzf"},
		outputs: [][]byte{[]byte("fixtures\x00"), []byte("fixtures\x00"), nil, nil},
		errors:  make([]error, 4),
	}
	if err := run(root, strings.NewReader(""), &bytes.Buffer{}, &bytes.Buffer{}, fake); err != nil {
		t.Fatal(err)
	}
	loaded, err := policy.Load(filepath.Join(root, policyName))
	if err != nil || len(loaded.Paths) != 1 || loaded.Paths[0].Path != "fixtures" {
		t.Fatalf("loaded = %#v, error = %v", loaded, err)
	}
}

func TestInitRejectsNonImmediateOrMalformedSelections(t *testing.T) {
	for _, test := range []struct {
		name      string
		selection []byte
	}{
		{name: "parent", selection: []byte("..\x00")},
		{name: "parent child", selection: []byte("../x\x00")},
		{name: "absolute", selection: []byte("/tmp/x\x00")},
		{name: "multiple components", selection: []byte("a/b\x00")},
		{name: "empty", selection: []byte("\x00")},
		{name: "dot", selection: []byte(".\x00")},
		{name: "missing NUL", selection: []byte("secret")},
	} {
		t.Run(test.name, func(t *testing.T) {
			root := t.TempDir()
			outside := filepath.Join(filepath.Dir(root), "x")
			if err := os.WriteFile(outside, []byte("outside"), 0o600); err != nil {
				t.Fatal(err)
			}
			fake := &fakeProcess{
				paths:   map[string]string{"fd": "/fd", "fzf": "/fzf"},
				outputs: [][]byte{test.selection, test.selection},
				errors:  make([]error, 2),
			}
			err := run(root, strings.NewReader(""), &bytes.Buffer{}, &bytes.Buffer{}, fake)
			if err == nil || !strings.Contains(err.Error(), "select paths") {
				t.Fatalf("error = %v, want invalid selection", err)
			}
			if len(fake.calls) != 2 {
				t.Fatalf("process calls = %d, want only fd and fzf", len(fake.calls))
			}
			if _, err := os.Lstat(filepath.Join(root, policyName)); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("policy stat error = %v, want not exist", err)
			}
			contents, readErr := os.ReadFile(outside)
			if readErr != nil || string(contents) != "outside" {
				t.Fatalf("outside contents = %q, error = %v", contents, readErr)
			}
		})
	}
}

func TestInitNormalizesAbsoluteImmediateChildSelection(t *testing.T) {
	root := t.TempDir()
	for _, test := range []struct {
		name      string
		selection string
	}{
		{name: "file", selection: filepath.Join(root, "secret file")},
		{name: "directory marker", selection: filepath.Join(root, "secret file") + string(filepath.Separator)},
	} {
		t.Run(test.name, func(t *testing.T) {
			entries, err := parseRecords(append([]byte(test.selection), 0), root)
			if err != nil || !reflect.DeepEqual(entries, []string{"secret file"}) {
				t.Fatalf("entries = %#v, error = %v", entries, err)
			}
		})
	}
}

func TestInitNormalizesRelativeDirectoryMarkerSelection(t *testing.T) {
	entries, err := parseRecords([]byte("./secret\x00secret-two/\x00"), t.TempDir())
	if err != nil || !reflect.DeepEqual(entries, []string{"secret", "secret-two"}) {
		t.Fatalf("entries = %#v, error = %v", entries, err)
	}
}

func TestInitRejectsAbsoluteSelectionOutsidePickerBoundary(t *testing.T) {
	root := t.TempDir()
	for _, test := range []struct {
		name string
		path string
	}{
		{name: "outside", path: filepath.Join(filepath.Dir(root), "outside")},
		{name: "root", path: root},
		{name: "nested descendant", path: filepath.Join(root, "directory", "secret")},
		{name: "unclean dot", path: filepath.Join(root, ".", "secret") + string(filepath.Separator) + ".." + string(filepath.Separator) + "secret"},
		{name: "repeated directory marker", path: filepath.Join(root, "directory") + string(filepath.Separator) + string(filepath.Separator)},
	} {
		t.Run(test.name, func(t *testing.T) {
			entries, err := parseRecords(append([]byte(test.path), 0), root)
			if err == nil || entries != nil {
				t.Fatalf("entries = %#v, error = %v, want rejection", entries, err)
			}
		})
	}
}

func TestInitRealFdOutputNormalizesToImmediateChildren(t *testing.T) {
	fd, err := exec.LookPath("fd")
	if err != nil {
		t.Skip("fd is not installed")
	}
	root := t.TempDir()
	if err := os.Mkdir(filepath.Join(root, "fake-secret"), 0o700); err != nil {
		t.Fatal(err)
	}
	args := []string{"--hidden", "--no-ignore", "--max-depth", "1", "--exclude", ".git", "--print0", ".", root}
	output, err := (osProcess{}).Run(fd, args, nil)
	if err != nil {
		t.Fatal(err)
	}
	entries, err := parseRecords(output, root)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(entries, []string{"fake-secret"}) {
		t.Fatalf("entries = %#v, want fake-secret", entries)
	}
}

func TestInitMissingDependencyAndSubprocessFailureCreateNoPolicy(t *testing.T) {
	for _, test := range []struct {
		name string
		fake *fakeProcess
		want string
	}{
		{name: "missing fzf", fake: &fakeProcess{paths: map[string]string{"fd": "/fd"}}, want: "find fzf executable"},
		{name: "fd failure", fake: &fakeProcess{paths: map[string]string{"fd": "/fd", "fzf": "/fzf"}, outputs: [][]byte{nil}, errors: []error{errors.New("boom")}}, want: "enumerate paths"},
		{name: "fzf failure", fake: &fakeProcess{paths: map[string]string{"fd": "/fd", "fzf": "/fzf"}, outputs: [][]byte{[]byte("x\x00"), nil}, errors: []error{nil, errors.New("boom")}}, want: "select paths"},
	} {
		t.Run(test.name, func(t *testing.T) {
			root := t.TempDir()
			err := run(root, strings.NewReader(""), &bytes.Buffer{}, &bytes.Buffer{}, test.fake)
			if err == nil || !strings.Contains(err.Error(), test.want) {
				t.Fatalf("error = %v, want containing %q", err, test.want)
			}
			if _, err := os.Stat(filepath.Join(root, policyName)); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("policy stat error = %v, want not exist", err)
			}
		})
	}
}

func TestInitCanHideGitHistory(t *testing.T) {
	root := t.TempDir()
	if err := os.Mkdir(filepath.Join(root, ".git"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "secret"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	fake := &fakeProcess{paths: map[string]string{"fd": "/fd", "fzf": "/fzf"}, outputs: [][]byte{[]byte("secret\x00"), []byte("secret\x00")}, errors: make([]error, 2)}
	var output bytes.Buffer
	var warnings bytes.Buffer
	if err := run(root, strings.NewReader("yes\nyes\n"), &output, &warnings, fake); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(output.String(), "Step 4/5: Allow network access?") || !strings.Contains(output.String(), "Step 5/5: Hide Git history?") || warnings.String() != "blind: warning: hiding Git history disables Git inside Blindfold until mediation exists\n" {
		t.Fatalf("output = %q, warnings = %q", output.String(), warnings.String())
	}
	loaded, err := policy.Load(filepath.Join(root, policyName))
	if err != nil || loaded.Settings.GitHistory != policy.GitHistoryHidden {
		t.Fatalf("policy = %#v, error = %v", loaded, err)
	}
}

func TestInitSettingsBareEnterKeepCompatibilityDefaults(t *testing.T) {
	root := t.TempDir()
	if err := os.Mkdir(filepath.Join(root, ".git"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "secret"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	fake := &fakeProcess{paths: map[string]string{"fd": "/fd", "fzf": "/fzf"}, outputs: [][]byte{[]byte("secret\x00"), []byte("secret\x00")}, errors: make([]error, 2)}
	var transcript bytes.Buffer
	if err := run(root, strings.NewReader("\n\n"), &transcript, &transcript, fake); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(transcript.String(), "Step 4/5: Allow network access?") || !strings.Contains(transcript.String(), "Step 5/5: Hide Git history?") {
		t.Fatalf("transcript = %q", transcript.String())
	}
	loaded, err := policy.Load(filepath.Join(root, policyName))
	if err != nil || len(loaded.Paths) != 1 || loaded.Paths[0].Path != "secret" || loaded.Settings.Network != policy.NetworkShared || loaded.Settings.GitHistory != policy.GitHistoryVisible {
		t.Fatalf("loaded = %#v, error = %v", loaded, err)
	}
}

func TestInitCanIsolateNetwork(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "secret"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	fake := &fakeProcess{paths: map[string]string{"fd": "/fd", "fzf": "/fzf"}, outputs: [][]byte{[]byte("secret\x00"), []byte("secret\x00")}, errors: make([]error, 2)}
	if err := run(root, strings.NewReader("no\n"), &bytes.Buffer{}, &bytes.Buffer{}, fake); err != nil {
		t.Fatal(err)
	}
	loaded, err := policy.Load(filepath.Join(root, policyName))
	if err != nil || loaded.Settings.Network != policy.NetworkIsolated {
		t.Fatalf("settings = %#v, error = %v", loaded.Settings, err)
	}
}

func TestInitReportsGitIgnoredEntriesAsHintsOnly(t *testing.T) {
	root := t.TempDir()
	if err := os.Mkdir(filepath.Join(root, ".git"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "ignored"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	absoluteIgnored := filepath.Join(root, "ignored") + "\x00"
	fake := &fakeProcess{
		paths:   map[string]string{"fd": "/fd", "fzf": "/fzf", "git": "/git"},
		outputs: [][]byte{[]byte(absoluteIgnored), []byte(absoluteIgnored), []byte(absoluteIgnored)},
		errors:  make([]error, 3),
	}
	var warnings bytes.Buffer
	if err := run(root, strings.NewReader("no\n"), &bytes.Buffer{}, &warnings, fake); err != nil {
		t.Fatal(err)
	}
	wantCall := processCall{name: "/git", args: []string{"-C", root, "check-ignore", "--stdin", "-z"}, input: []byte(absoluteIgnored)}
	if !reflect.DeepEqual(fake.calls[1], wantCall) {
		t.Fatalf("Git call = %#v, want %#v", fake.calls[1], wantCall)
	}
	if !strings.Contains(warnings.String(), "ignored is Git-ignored; ignore status is not imported as policy") {
		t.Fatalf("warnings = %q", warnings.String())
	}
	contents, err := os.ReadFile(filepath.Join(root, policyName))
	if err != nil || bytes.Count(contents, []byte("[[paths]]")) != 1 {
		t.Fatalf("policy = %q, error = %v", contents, err)
	}
}

func TestInitRefusesExistingPolicy(t *testing.T) {
	root := t.TempDir()
	destination := filepath.Join(root, policyName)
	if err := os.WriteFile(destination, []byte("original"), 0o600); err != nil {
		t.Fatal(err)
	}
	err := run(root, strings.NewReader(""), &bytes.Buffer{}, &bytes.Buffer{}, &fakeProcess{})
	contents, readErr := os.ReadFile(destination)
	if err == nil || readErr != nil || string(contents) != "original" {
		t.Fatalf("error = %v, contents = %q, read error = %v", err, contents, readErr)
	}
}

func TestInitAtomicPublisherRefusesOverwriteRace(t *testing.T) {
	root := t.TempDir()
	destination := filepath.Join(root, policyName)
	publisherCalled := false
	err := createPolicyWithPublisher(destination, []string{"secret"}, func(temporary, destination string) error {
		publisherCalled = true
		if _, err := os.Stat(temporary); err != nil {
			t.Fatalf("temporary policy does not exist at publication: %v", err)
		}
		if err := os.WriteFile(destination, []byte("racer"), 0o600); err != nil {
			t.Fatal(err)
		}
		return os.Link(temporary, destination)
	})
	contents, readErr := os.ReadFile(destination)
	if !publisherCalled || err == nil || !strings.Contains(err.Error(), "already exists") || readErr != nil || string(contents) != "racer" {
		t.Fatalf("error = %v, contents = %q, read error = %v", err, contents, readErr)
	}
	matches, globErr := filepath.Glob(filepath.Join(root, ".blindfold.toml.tmp-*"))
	if globErr != nil || len(matches) != 0 {
		t.Fatalf("temporary files = %v, error = %v", matches, globErr)
	}
}

func TestInitDeduplicatesSelectedRules(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "secret"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	fake := &fakeProcess{paths: map[string]string{"fd": "/fd", "fzf": "/fzf"}, outputs: [][]byte{[]byte("secret\x00"), []byte("secret\x00secret\x00")}, errors: make([]error, 2)}
	if err := run(root, strings.NewReader(""), &bytes.Buffer{}, &bytes.Buffer{}, fake); err != nil {
		t.Fatal(err)
	}
	loaded, err := policy.Load(filepath.Join(root, policyName))
	if err != nil || len(loaded.Paths) != 1 || loaded.Paths[0].Path != "secret" {
		t.Fatalf("loaded = %#v, error = %v", loaded, err)
	}
}

func TestInitWritesTOMLCompatibleFilenameEscapes(t *testing.T) {
	root := t.TempDir()
	destination := filepath.Join(root, policyName)
	want := []string{"quote\"", `back\slash`, "new\nline", "tab\tname", "bell\aname"}
	if err := createPolicy(destination, want); err != nil {
		t.Fatal(err)
	}
	loaded, err := policy.Load(destination)
	if err != nil {
		t.Fatal(err)
	}
	got := make([]string, len(loaded.Paths))
	for index, rule := range loaded.Paths {
		got[index] = rule.Path
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("paths = %#v, want %#v", got, want)
	}
}
