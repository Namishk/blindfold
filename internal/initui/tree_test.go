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
	input := bufio.NewReader(strings.NewReader("\x1b[C \x1b[D\x1b[B \r"))
	var output bytes.Buffer
	paths, err := browseTree(input, &output, root)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"config/token", "visible"}
	if !reflect.DeepEqual(paths, want) {
		t.Fatalf("paths = %#v, want %#v", paths, want)
	}
	if !strings.Contains(output.String(), "[x] token") || !strings.Contains(output.String(), "Step 3/3") {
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
	if !reflect.DeepEqual(paths, []string{"private"}) {
		t.Fatalf("paths = %#v, want private directory", paths)
	}
}

func TestTreeBrowserCancellationReturnsNoSelection(t *testing.T) {
	paths, err := browseTree(bufio.NewReader(strings.NewReader("\x03")), &bytes.Buffer{}, t.TempDir())
	if !errors.Is(err, ErrCancelled) || paths != nil {
		t.Fatalf("paths = %#v, error = %v", paths, err)
	}
}
