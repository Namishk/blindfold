package initui

import (
	"bufio"
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"blindfold/internal/policy"
)

func TestTreeBrowserSelectsAcrossDirectoryLevels(t *testing.T) {
	root := t.TempDir()
	if err := os.Mkdir(filepath.Join(root, "config"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "config", "token"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "visible"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	input := bufio.NewReader(strings.NewReader("\x1b[C \x1b[C\x1b[C\x7f\x1b[B \r"))
	var output bytes.Buffer
	paths, err := browseTree(input, &output, root)
	if err != nil {
		t.Fatal(err)
	}
	want := []selectedPath{{path: "config/token", access: policy.AccessReadWrite}, {path: "visible", access: policy.AccessDeny}}
	if !reflect.DeepEqual(paths, want) {
		t.Fatalf("paths = %#v, want %#v", paths, want)
	}
	if !strings.Contains(output.String(), "[x] token  <read-write>") || !strings.Contains(output.String(), "Step 3/5") {
		t.Fatalf("browser output = %q", output.String())
	}
}

func TestSelectedProjectPathAcceptsNestedPathAndRejectsTraversal(t *testing.T) {
	root := t.TempDir()
	absolute, err := selectedProjectPath(root, "config/token")
	if err != nil || absolute != filepath.Join(root, "config", "token") {
		t.Fatalf("absolute = %q, error = %v", absolute, err)
	}
	if _, err := selectedProjectPath(root, "../token"); err == nil {
		t.Fatal("parent traversal was accepted")
	}
}

func TestTreeBrowserTogglesDirectoryCheckbox(t *testing.T) {
	root := t.TempDir()
	if err := os.Mkdir(filepath.Join(root, "private"), 0o700); err != nil {
		t.Fatal(err)
	}
	paths, err := browseTree(bufio.NewReader(strings.NewReader(" \r")), &bytes.Buffer{}, root)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(paths, []selectedPath{{path: "private", access: policy.AccessDeny}}) {
		t.Fatalf("paths = %#v, want private directory", paths)
	}
}

func TestTreeBrowserPreservesSelectionsAndCursorAcrossDirectoryNavigation(t *testing.T) {
	root := t.TempDir()
	for _, directory := range []string{"first", "private"} {
		if err := os.Mkdir(filepath.Join(root, directory), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(root, "private", "token"), nil, 0o600); err != nil {
		t.Fatal(err)
	}

	input := bufio.NewReader(strings.NewReader("\x1b[B\x1b[C \x7f\x1b[C\r"))
	var output bytes.Buffer
	paths, err := browseTree(input, &output, root)
	if err != nil {
		t.Fatal(err)
	}
	want := []selectedPath{{path: "private/token", access: policy.AccessDeny}}
	if !reflect.DeepEqual(paths, want) {
		t.Fatalf("paths = %#v, want %#v", paths, want)
	}
	if !strings.Contains(output.String(), "[~] private/") {
		t.Fatalf("browser output = %q, want saved descendant selection", output.String())
	}
	if strings.Count(output.String(), "[x] token  <deny>") != 2 {
		t.Fatalf("browser output = %q, want selected file before and after re-entry", output.String())
	}
}

func TestTreeBrowserCancellationReturnsNoSelection(t *testing.T) {
	paths, err := browseTree(bufio.NewReader(strings.NewReader("\x03")), &bytes.Buffer{}, t.TempDir())
	if !errors.Is(err, ErrCancelled) || paths != nil {
		t.Fatalf("paths = %#v, error = %v", paths, err)
	}
}
