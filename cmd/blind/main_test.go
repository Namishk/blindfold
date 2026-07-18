package main

import (
	"bytes"
	"fmt"
	"runtime"
	"testing"

	"blindfold/internal/policy"
)

func TestHelpDoesNotRequirePolicy(t *testing.T) {
	var stdout bytes.Buffer
	var stderr bytes.Buffer

	exitCode := run([]string{"--help"}, &stdout, &stderr)

	if exitCode != 0 {
		t.Fatalf("exit code = %d, want 0", exitCode)
	}
	const expected = `Usage:
  blind init [project]
  blind codex [arguments...]
  blind explain
  blind dry-run [codex arguments...]
  blind version

Blindfold runs Codex with repository-selected paths made inaccessible.
`
	if stdout.String() != expected {
		t.Fatalf("stdout = %q, want %q", stdout.String(), expected)
	}
	if stderr.String() != "" {
		t.Fatalf("stderr = %q, want empty", stderr.String())
	}
}

func TestVersionReportsBuildGoAndPolicyVersions(t *testing.T) {
	var stdout bytes.Buffer
	var stderr bytes.Buffer

	exitCode := run([]string{"version"}, &stdout, &stderr)

	if exitCode != 0 {
		t.Fatalf("exit code = %d, want 0", exitCode)
	}
	expected := fmt.Sprintf("blind %s (%s, policy version %d)\n", buildVersion, runtime.Version(), policy.CurrentVersion)
	if stdout.String() != expected {
		t.Fatalf("stdout = %q, want %q", stdout.String(), expected)
	}
	if stderr.String() != "" {
		t.Fatalf("stderr = %q, want empty", stderr.String())
	}
}

func TestUnknownCommandIsAUsageError(t *testing.T) {
	var stdout bytes.Buffer
	var stderr bytes.Buffer

	exitCode := run([]string{"launch"}, &stdout, &stderr)

	if exitCode != 2 {
		t.Fatalf("exit code = %d, want 2", exitCode)
	}
	if stdout.String() != "" {
		t.Fatalf("stdout = %q, want empty", stdout.String())
	}
	const expected = `blind: unknown command "launch"
Usage:
  blind init [project]
  blind codex [arguments...]
  blind explain
  blind dry-run [codex arguments...]
  blind version

Blindfold runs Codex with repository-selected paths made inaccessible.
`
	if stderr.String() != expected {
		t.Fatalf("stderr = %q, want %q", stderr.String(), expected)
	}
}
