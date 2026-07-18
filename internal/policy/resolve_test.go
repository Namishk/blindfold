package policy

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestResolveRelativePathFromPolicyDirectory(t *testing.T) {
	policyDirectory := t.TempDir()
	target := filepath.Join(policyDirectory, "private", "credentials")
	mustCreateDirectory(t, target)
	rule := PathRule{Path: "private/credentials", Access: AccessDeny, Optional: true, Reason: "credentials"}

	resolved, err := ResolvePath(rule, policyDirectory, "/fake/home", nil)
	if err != nil {
		t.Fatalf("resolve path: %v", err)
	}

	expected := ResolvedPathRule{Rule: rule, AbsolutePath: target, CanonicalPath: target}
	if resolved != expected {
		t.Fatalf("resolved rule = %#v, want %#v", resolved, expected)
	}
}

func TestResolveAbsolutePath(t *testing.T) {
	target := t.TempDir()
	rule := PathRule{Path: target, Access: AccessReadOnly}

	resolved, err := ResolvePath(rule, "/unused", "/fake/home", nil)
	if err != nil {
		t.Fatalf("resolve path: %v", err)
	}
	if resolved.AbsolutePath != target || resolved.CanonicalPath != target {
		t.Fatalf("resolved paths = %q, %q, want %q, %q", resolved.AbsolutePath, resolved.CanonicalPath, target, target)
	}
}

func TestResolveHomePaths(t *testing.T) {
	homeDirectory := t.TempDir()
	nestedTarget := filepath.Join(homeDirectory, "secrets")
	mustCreateDirectory(t, nestedTarget)

	tests := []struct {
		name string
		path string
		want string
	}{
		{name: "home itself", path: "~", want: homeDirectory},
		{name: "home child", path: "~/secrets", want: nestedTarget},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			resolved, err := ResolvePath(PathRule{Path: test.path}, "/unused", homeDirectory, nil)
			if err != nil {
				t.Fatalf("resolve path: %v", err)
			}
			if resolved.AbsolutePath != test.want || resolved.CanonicalPath != test.want {
				t.Fatalf("resolved paths = %q, %q, want %q", resolved.AbsolutePath, resolved.CanonicalPath, test.want)
			}
		})
	}
}

func TestResolveWholeEnvironmentVariables(t *testing.T) {
	target := t.TempDir()
	lookup := func(name string) (string, bool) {
		if name != "BLINDFOLD_TARGET_2" {
			return "", false
		}
		return target, true
	}

	for _, path := range []string{"$BLINDFOLD_TARGET_2", "${BLINDFOLD_TARGET_2}"} {
		t.Run(path, func(t *testing.T) {
			resolved, err := ResolvePath(PathRule{Path: path}, "/unused", "/fake/home", lookup)
			if err != nil {
				t.Fatalf("resolve path: %v", err)
			}
			if resolved.AbsolutePath != target || resolved.CanonicalPath != target {
				t.Fatalf("resolved paths = %q, %q, want %q", resolved.AbsolutePath, resolved.CanonicalPath, target)
			}
		})
	}
}

func TestResolveCleansPath(t *testing.T) {
	policyDirectory := t.TempDir()
	target := filepath.Join(policyDirectory, "target")
	mustCreateDirectory(t, target)

	resolved, err := ResolvePath(PathRule{Path: "unused/../target/."}, policyDirectory, "/fake/home", nil)
	if err != nil {
		t.Fatalf("resolve path: %v", err)
	}
	if resolved.AbsolutePath != target {
		t.Fatalf("absolute path = %q, want %q", resolved.AbsolutePath, target)
	}
}

func TestResolveCanonicalizesSymlink(t *testing.T) {
	directory := t.TempDir()
	target := filepath.Join(directory, "target")
	mustCreateDirectory(t, target)
	link := filepath.Join(directory, "link")
	if err := os.Symlink(target, link); err != nil {
		t.Fatalf("create symlink: %v", err)
	}

	resolved, err := ResolvePath(PathRule{Path: "link"}, directory, "/fake/home", nil)
	if err != nil {
		t.Fatalf("resolve path: %v", err)
	}
	if resolved.AbsolutePath != link || resolved.CanonicalPath != target {
		t.Fatalf("resolved paths = %q, %q, want %q, %q", resolved.AbsolutePath, resolved.CanonicalPath, link, target)
	}
}

func TestResolveMissingTargetRetainsAbsolutePath(t *testing.T) {
	directory := t.TempDir()
	missing := filepath.Join(directory, "missing")
	rule := PathRule{Path: "missing", Access: AccessDeny, Optional: true, Reason: "may not exist"}

	resolved, err := ResolvePath(rule, directory, "/fake/home", nil)
	if err != nil {
		t.Fatalf("resolve path: %v", err)
	}
	expected := ResolvedPathRule{Rule: rule, AbsolutePath: missing}
	if resolved != expected {
		t.Fatalf("resolved rule = %#v, want %#v", resolved, expected)
	}
}

func TestResolveSymlinkLoopReturnsZeroRuleWithContext(t *testing.T) {
	directory := t.TempDir()
	first := filepath.Join(directory, "first")
	second := filepath.Join(directory, "second")
	if err := os.Symlink(second, first); err != nil {
		t.Fatalf("create first symlink: %v", err)
	}
	if err := os.Symlink(first, second); err != nil {
		t.Fatalf("create second symlink: %v", err)
	}

	resolved, err := ResolvePath(PathRule{Path: "first"}, directory, "/fake/home", nil)
	if resolved != (ResolvedPathRule{}) {
		t.Fatalf("resolved rule = %#v, want zero value", resolved)
	}
	if err == nil || !strings.Contains(err.Error(), "evaluate symlinks "+first+":") {
		t.Fatalf("error = %v, want symlink evaluation and path context", err)
	}
}

func TestExpandRejectsUnsupportedPaths(t *testing.T) {
	tests := []struct {
		name          string
		path          string
		homeDirectory string
		lookup        EnvironmentLookup
		wantError     string
	}{
		{name: "embedded variable", path: "private/$TOKEN", wantError: "embedded environment expansion is unsupported"},
		{name: "unset variable", path: "$MISSING", lookup: func(string) (string, bool) { return "", false }, wantError: "environment variable MISSING is unresolved"},
		{name: "relative variable", path: "${TARGET}", lookup: func(string) (string, bool) { return "relative", true }, wantError: "environment variable TARGET value \"relative\" is not absolute"},
		{name: "invalid variable name", path: "$2TARGET", wantError: "unsupported environment expansion"},
		{name: "nonportable variable name", path: "$TÄRGET", wantError: "unsupported environment expansion"},
		{name: "empty home", path: "~", wantError: "home directory is unresolved"},
		{name: "relative home", path: "~/target", homeDirectory: "relative", wantError: "home directory \"relative\" is not absolute"},
		{name: "named home", path: "~someone/target", homeDirectory: "/home/fake", wantError: "unsupported home expansion"},
		{name: "glob star", path: "private/*", wantError: "glob syntax is unsupported"},
		{name: "glob question", path: "private/?", wantError: "glob syntax is unsupported"},
		{name: "character class", path: "private/[ab]", wantError: "glob syntax is unsupported"},
		{name: "command substitution", path: "$(command)", wantError: "shell syntax is unsupported"},
		{name: "semicolon", path: "private;command", wantError: "shell syntax is unsupported"},
		{name: "pipe", path: "private|command", wantError: "shell syntax is unsupported"},
		{name: "redirect", path: "private>output", wantError: "shell syntax is unsupported"},
		{name: "backticks", path: "`command`", wantError: "shell syntax is unsupported"},
		{name: "braces", path: "private/{one,two}", wantError: "brace syntax is unsupported"},
		{name: "malformed variable braces", path: "${TARGET", wantError: "unsupported environment expansion"},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			resolved, err := ResolvePath(PathRule{Path: test.path}, t.TempDir(), test.homeDirectory, test.lookup)
			if resolved != (ResolvedPathRule{}) {
				t.Fatalf("resolved rule = %#v, want zero value", resolved)
			}
			if err == nil || !strings.Contains(err.Error(), test.wantError) {
				t.Fatalf("error = %v, want text %q", err, test.wantError)
			}
		})
	}
}

func mustCreateDirectory(t *testing.T, path string) {
	t.Helper()
	if err := os.MkdirAll(path, 0o755); err != nil {
		t.Fatalf("create directory %s: %v", path, err)
	}
}
