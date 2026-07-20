package main

import (
	"bytes"
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"
)

func TestDemoBinaryVerifiesEverySandboxBoundary(t *testing.T) {
	if testing.Short() {
		t.Skip("Bubblewrap integration test")
	}
	if _, err := exec.LookPath("bwrap"); err != nil {
		t.Fatalf("Bubblewrap integration prerequisite: %v", err)
	}
	root := t.TempDir()
	binary := filepath.Join(root, "blind")
	build := exec.Command("go", "build", "-o", binary, ".")
	build.Env = append(os.Environ(), "GOCACHE=/tmp/codex-go-build")
	if output, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build demo binary: %v: %s", err, output)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	command := exec.CommandContext(ctx, binary, "demo")
	var stdout, stderr bytes.Buffer
	command.Stdout = &stdout
	command.Stderr = &stderr
	if err := command.Run(); err != nil {
		t.Fatalf("run demo: %v, stderr: %s", err, stderr.String())
	}
	if ctx.Err() != nil {
		t.Fatalf("demo timed out: %v", ctx.Err())
	}
	for _, line := range []string{
		"PASS deny blocks file and directory reads and writes",
		"PASS read-only content is readable but immutable",
		"PASS read-write project content is writable",
		"PASS external read-write cache is writable",
		"PASS isolated network uses a private namespace",
		"PASS hidden Git metadata is inaccessible",
		"PASS active policy is immutable",
		"All Blindfold demo checks passed.",
	} {
		if !strings.Contains(stdout.String(), line+"\n") {
			t.Fatalf("stdout did not contain %q: %s", line, stdout.String())
		}
	}
	match := regexp.MustCompile(`(?m)^Created disposable demo at (.+)$`).FindStringSubmatch(stdout.String())
	if len(match) != 2 {
		t.Fatalf("demo path missing from stdout: %s", stdout.String())
	}
	if _, err := os.Stat(filepath.Dir(match[1])); !os.IsNotExist(err) {
		t.Fatalf("demo root still exists: %s, error: %v", filepath.Dir(match[1]), err)
	}
	if stderr.String() != "" {
		t.Fatalf("stderr = %q, want empty", stderr.String())
	}
}

func TestParseDemoAgentRejectsUnsupportedArguments(t *testing.T) {
	for _, args := range [][]string{{"codex"}, {"--unknown"}, {"--codex", "extra"}} {
		if _, err := parseDemoAgent(args); err == nil {
			t.Fatalf("parseDemoAgent(%q) unexpectedly succeeded", args)
		}
	}
	for argument, want := range map[string]string{"--codex": "codex", "--claude": "claude", "--opencode": "opencode"} {
		got, err := parseDemoAgent([]string{argument})
		if err != nil || got != want {
			t.Fatalf("parseDemoAgent(%q) = %q, %v, want %q", argument, got, err, want)
		}
	}
}
