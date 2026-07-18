package policy

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"
)

func TestFindReturnsPolicyInCurrentDirectoryWithoutReadingContents(t *testing.T) {
	projectRoot := t.TempDir()
	policyPath := filepath.Join(projectRoot, policyFilename)
	if err := os.WriteFile(policyPath, []byte("not valid TOML = ["), 0o600); err != nil {
		t.Fatalf("write policy: %v", err)
	}

	gotPolicyPath, gotProjectRoot, err := Find(projectRoot)

	if err != nil {
		t.Fatalf("Find() error = %v", err)
	}
	if gotPolicyPath != policyPath {
		t.Fatalf("policy path = %q, want %q", gotPolicyPath, policyPath)
	}
	if gotProjectRoot != projectRoot {
		t.Fatalf("project root = %q, want %q", gotProjectRoot, projectRoot)
	}
}

func TestFindReturnsPolicyFromNestedDirectory(t *testing.T) {
	projectRoot := t.TempDir()
	policyPath := filepath.Join(projectRoot, policyFilename)
	if err := os.WriteFile(policyPath, nil, 0o600); err != nil {
		t.Fatalf("write policy: %v", err)
	}
	startDirectory := filepath.Join(projectRoot, "one", "two")
	if err := os.MkdirAll(startDirectory, 0o700); err != nil {
		t.Fatalf("create nested directory: %v", err)
	}

	gotPolicyPath, gotProjectRoot, err := Find(startDirectory)

	if err != nil {
		t.Fatalf("Find() error = %v", err)
	}
	if gotPolicyPath != policyPath {
		t.Fatalf("policy path = %q, want %q", gotPolicyPath, policyPath)
	}
	if gotProjectRoot != projectRoot {
		t.Fatalf("project root = %q, want %q", gotProjectRoot, projectRoot)
	}
}

func TestFindStopsAfterInspectingFilesystemRoot(t *testing.T) {
	outerDirectory := t.TempDir()
	stopDirectory := filepath.Join(outerDirectory, "root")
	startDirectory := filepath.Join(stopDirectory, "nested")
	if err := os.MkdirAll(startDirectory, 0o700); err != nil {
		t.Fatalf("create start directory: %v", err)
	}
	if err := os.WriteFile(filepath.Join(outerDirectory, policyFilename), nil, 0o600); err != nil {
		t.Fatalf("write policy above root: %v", err)
	}
	wantError := fmt.Sprintf("find policy from %s: %s not found", startDirectory, policyFilename)

	policyPath, projectRoot, err := find(startDirectory, stopDirectory)

	if policyPath != "" {
		t.Fatalf("policy path = %q, want %q", policyPath, "")
	}
	if projectRoot != "" {
		t.Fatalf("project root = %q, want %q", projectRoot, "")
	}
	if err == nil || err.Error() != wantError {
		t.Fatalf("Find() error = %v, want %q", err, wantError)
	}
}

func TestFindReturnsMissingPolicyErrorForSuppliedDirectory(t *testing.T) {
	startDirectory := t.TempDir()
	wantError := fmt.Sprintf("find policy from %s: %s not found", startDirectory, policyFilename)

	policyPath, projectRoot, err := Find(startDirectory)

	if policyPath != "" {
		t.Fatalf("policy path = %q, want %q", policyPath, "")
	}
	if projectRoot != "" {
		t.Fatalf("project root = %q, want %q", projectRoot, "")
	}
	if err == nil || err.Error() != wantError {
		t.Fatalf("Find() error = %v, want %q", err, wantError)
	}
}

func TestFindRejectsDirectoryPolicy(t *testing.T) {
	projectRoot := t.TempDir()
	policyPath := filepath.Join(projectRoot, policyFilename)
	if err := os.Mkdir(policyPath, 0o700); err != nil {
		t.Fatalf("create policy directory: %v", err)
	}
	wantError := fmt.Sprintf("inspect policy %s: policy must be a regular file", policyPath)

	gotPolicyPath, gotProjectRoot, err := Find(projectRoot)

	if gotPolicyPath != "" {
		t.Fatalf("policy path = %q, want %q", gotPolicyPath, "")
	}
	if gotProjectRoot != "" {
		t.Fatalf("project root = %q, want %q", gotProjectRoot, "")
	}
	if err == nil || err.Error() != wantError {
		t.Fatalf("Find() error = %v, want %q", err, wantError)
	}
}

func TestFindRejectsSymlinkPolicy(t *testing.T) {
	projectRoot := t.TempDir()
	targetPath := filepath.Join(projectRoot, "policy-target")
	if err := os.WriteFile(targetPath, nil, 0o600); err != nil {
		t.Fatalf("write symlink target: %v", err)
	}
	policyPath := filepath.Join(projectRoot, policyFilename)
	if err := os.Symlink(targetPath, policyPath); err != nil {
		t.Fatalf("create policy symlink: %v", err)
	}
	wantError := fmt.Sprintf("inspect policy %s: policy must be a regular file", policyPath)

	gotPolicyPath, gotProjectRoot, err := Find(projectRoot)

	if gotPolicyPath != "" {
		t.Fatalf("policy path = %q, want %q", gotPolicyPath, "")
	}
	if gotProjectRoot != "" {
		t.Fatalf("project root = %q, want %q", gotProjectRoot, "")
	}
	if err == nil || err.Error() != wantError {
		t.Fatalf("Find() error = %v, want %q", err, wantError)
	}
}
