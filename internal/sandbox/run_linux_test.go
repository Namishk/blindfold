//go:build linux

package sandbox

import (
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"syscall"
	"testing"
)

func TestRunMapsArgumentsEnvironmentAndDescriptors(t *testing.T) {
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	executable, err = filepath.EvalSymlinks(executable)
	if err != nil {
		t.Fatal(err)
	}
	first := writeRunDescriptor(t, "first descriptor")
	second := writeRunDescriptor(t, "second descriptor")
	defer closeRunFile(t, first)
	defer closeRunFile(t, second)
	plan := Plan{
		Executable: executable,
		Args:       []string{"--literal", "two words", "$HOME"},
		ExtraFiles: []*os.File{first, second},
		Mounts:     []MountExplanation{{Operation: MountBaseHostReadOnly}},
	}
	sentinel := errors.New("injected exec failure")
	called := 0
	exec := func(path string, argv, environment []string) error {
		called++
		if path != executable {
			t.Errorf("path = %q, want %q", path, executable)
		}
		wantArgv := []string{executable, "--literal", "two words", "$HOME"}
		if !reflect.DeepEqual(argv, wantArgv) {
			t.Errorf("argv = %#v, want %#v", argv, wantArgv)
		}
		if !reflect.DeepEqual(environment, os.Environ()) {
			t.Errorf("environment was not preserved")
		}
		for index, want := range []string{"first descriptor", "second descriptor"} {
			buffer := make([]byte, len(want))
			if _, readErr := syscall.Read(3+index, buffer); readErr != nil {
				t.Errorf("read child descriptor %d: %v", 3+index, readErr)
			} else if string(buffer) != want {
				t.Errorf("child descriptor %d = %q, want %q", 3+index, buffer, want)
			}
		}
		return sentinel
	}

	err = runPlan(plan, exec)
	if !errors.Is(err, sentinel) || called != 1 {
		t.Fatalf("runPlan error = %v, calls = %d", err, called)
	}
	for index, file := range plan.ExtraFiles {
		if _, err := file.Stat(); err != nil {
			t.Fatalf("owned input descriptor %d was closed: %v", index, err)
		}
	}
}

func TestRunRejectsIncompletePlansWithoutExec(t *testing.T) {
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	executable, err = filepath.EvalSymlinks(executable)
	if err != nil {
		t.Fatal(err)
	}
	tests := []Plan{
		{},
		{Executable: "relative", Args: []string{"arg"}, Mounts: []MountExplanation{{Operation: MountBaseHostReadOnly}}},
		{Executable: executable, Mounts: []MountExplanation{{Operation: MountBaseHostReadOnly}}},
		{Executable: executable, Args: []string{"arg"}},
		{Executable: executable, Args: []string{"arg"}, ExtraFiles: []*os.File{nil}, Mounts: []MountExplanation{{Operation: MountBaseHostReadOnly}}},
	}
	for _, plan := range tests {
		called := false
		err := runPlan(plan, func(string, []string, []string) error { called = true; return nil })
		if err == nil || called {
			t.Fatalf("runPlan(%#v) = %v, exec called = %t", plan, err, called)
		}
	}
}

func TestRunRestoresPreexistingChildDescriptorAfterExecFailure(t *testing.T) {
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	executable, err = filepath.EvalSymlinks(executable)
	if err != nil {
		t.Fatal(err)
	}
	originalFD3, duplicateErr := syscall.Dup(3)
	hadOriginalFD3 := duplicateErr == nil
	if duplicateErr != nil && !errors.Is(duplicateErr, syscall.EBADF) {
		t.Fatal(duplicateErr)
	}
	defer func() {
		if hadOriginalFD3 {
			if err := syscall.Dup2(originalFD3, 3); err != nil {
				t.Errorf("restore test-process descriptor 3: %v", err)
			}
			if err := syscall.Close(originalFD3); err != nil {
				t.Errorf("close saved test-process descriptor: %v", err)
			}
			return
		}
		if err := syscall.Close(3); err != nil && !errors.Is(err, syscall.EBADF) {
			t.Errorf("close test descriptor 3: %v", err)
		}
	}()
	preexisting := writeRunDescriptor(t, "preexisting")
	defer closeRunFile(t, preexisting)
	if err := syscall.Dup2(int(preexisting.Fd()), 3); err != nil {
		t.Fatal(err)
	}
	mapped := writeRunDescriptor(t, "mapped")
	defer closeRunFile(t, mapped)
	plan := Plan{Executable: executable, Args: []string{"arg"}, ExtraFiles: []*os.File{mapped}, Mounts: []MountExplanation{{Operation: MountBaseHostReadOnly}}}
	sentinel := errors.New("exec failure")
	err = runPlan(plan, func(string, []string, []string) error {
		buffer := make([]byte, len("mapped"))
		if _, err := syscall.Read(3, buffer); err != nil || string(buffer) != "mapped" {
			t.Fatalf("mapped descriptor read = %q, %v", buffer, err)
		}
		return sentinel
	})
	if !errors.Is(err, sentinel) {
		t.Fatal(err)
	}
	buffer := make([]byte, len("preexisting"))
	if _, err := syscall.Read(3, buffer); err != nil || string(buffer) != "preexisting" {
		t.Fatalf("restored descriptor read = %q, %v", buffer, err)
	}
}

func writeRunDescriptor(t *testing.T, content string) *os.File {
	t.Helper()
	path := filepath.Join(t.TempDir(), strings.ReplaceAll(content, " ", "-"))
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	file, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	return file
}

func closeRunFile(t *testing.T, file *os.File) {
	t.Helper()
	if err := file.Close(); err != nil {
		t.Errorf("close fixture descriptor: %v", err)
	}
}
