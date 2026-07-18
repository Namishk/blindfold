package sandbox

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func TestCodexArgsAcceptsDirectoryOptionSpellings(t *testing.T) {
	fixture := newCodexFixture(t)
	tests := [][]string{
		{"-C", "child"},
		{"-C=child"},
		{"-Cchild"},
		{"--cd", "child"},
		{"--cd=child"},
		{"-C", fixture.child, "--cd=" + fixture.project},
	}
	for _, args := range tests {
		t.Run(strings.Join(args, "_"), func(t *testing.T) {
			original := append([]string(nil), args...)
			got, err := ValidateCodexArgs(args, fixture.project, fixture.project)
			if err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(got, original) {
				t.Fatalf("args = %#v, want literal %#v", got, original)
			}
			got[0] = "changed"
			if !reflect.DeepEqual(args, original) {
				t.Fatalf("input mutated: %#v", args)
			}
		})
	}
}

func TestCodexArgsRejectsEmptyDirectoryValues(t *testing.T) {
	fixture := newCodexFixture(t)
	for _, args := range [][]string{{"-C"}, {"-C", ""}, {"-C="}, {"--cd"}, {"--cd", ""}, {"--cd="}} {
		t.Run(strings.Join(args, "_"), func(t *testing.T) {
			got, err := ValidateCodexArgs(args, fixture.project, fixture.project)
			if err == nil || got != nil || !strings.Contains(err.Error(), "requires a non-empty directory") {
				t.Fatalf("args = %#v, error = %v", got, err)
			}
		})
	}
}

func TestCodexArgsRejectsEveryOutsideProjectTarget(t *testing.T) {
	fixture := newCodexFixture(t)
	file := filepath.Join(fixture.project, "file")
	if err := os.WriteFile(file, []byte("not a directory"), 0o600); err != nil {
		t.Fatal(err)
	}
	escape := filepath.Join(fixture.project, "escape")
	if err := os.Symlink(fixture.outside, escape); err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		name string
		args []string
	}{
		{name: "parent traversal", args: []string{"--cd", ".."}},
		{name: "absolute outside", args: []string{"--cd=" + fixture.outside}},
		{name: "sibling prefix", args: []string{"-C", fixture.sibling}},
		{name: "symlink escape", args: []string{"-Cescape"}},
		{name: "missing", args: []string{"--cd", "missing"}},
		{name: "file", args: []string{"-C=" + file}},
		{name: "one invalid among multiple", args: []string{"-C", fixture.child, "--cd", fixture.outside}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			got, err := ValidateCodexArgs(test.args, fixture.project, fixture.project)
			if err == nil || got != nil {
				t.Fatalf("args = %#v, error = %v", got, err)
			}
		})
	}
}

func TestCodexArgsStopsOptionParsingAtSeparator(t *testing.T) {
	fixture := newCodexFixture(t)
	args := []string{"exec", "--", "--cd", fixture.outside, "-C"}
	got, err := ValidateCodexArgs(args, fixture.project, fixture.project)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got, args) {
		t.Fatalf("args = %#v, want %#v", got, args)
	}
}

func TestCodexArgsValidatesCanonicalDirectoryInputs(t *testing.T) {
	fixture := newCodexFixture(t)
	workingLink := filepath.Join(fixture.root, "working-link")
	if err := os.Symlink(fixture.project, workingLink); err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(fixture.root, "file")
	if err := os.WriteFile(file, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	tests := []struct{ name, working, project string }{
		{name: "relative working", working: ".", project: fixture.project},
		{name: "symlink working", working: workingLink, project: fixture.project},
		{name: "missing working", working: filepath.Join(fixture.root, "missing"), project: fixture.project},
		{name: "file working", working: file, project: fixture.project},
		{name: "relative project", working: fixture.project, project: "."},
		{name: "missing project", working: fixture.project, project: filepath.Join(fixture.root, "missing")},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			got, err := ValidateCodexArgs(nil, test.working, test.project)
			if err == nil || got != nil {
				t.Fatalf("args = %#v, error = %v", got, err)
			}
		})
	}
}

type codexFixture struct {
	root, project, child, outside, sibling string
}

func newCodexFixture(t *testing.T) codexFixture {
	t.Helper()
	root := t.TempDir()
	fixture := codexFixture{
		root:    root,
		project: filepath.Join(root, "project"),
		child:   filepath.Join(root, "project", "child"),
		outside: filepath.Join(root, "outside"),
		sibling: filepath.Join(root, "project-sibling"),
	}
	for _, directory := range []string{fixture.child, fixture.outside, fixture.sibling} {
		if err := os.MkdirAll(directory, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	return fixture
}
