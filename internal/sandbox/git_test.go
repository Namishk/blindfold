package sandbox

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func TestGitMissingRootMetadataIsValid(t *testing.T) {
	project := t.TempDir()
	got, err := DiscoverGitMetadata(project, GitModeAllowed)
	if err != nil {
		t.Fatal(err)
	}
	want := GitMetadata{RootKind: GitRootAbsent, VisibleGitPath: filepath.Join(project, ".git")}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("metadata = %#v, want %#v", got, want)
	}
}

func TestGitDirectoryInsideProjectNeedsNoExternalTarget(t *testing.T) {
	project := t.TempDir()
	gitDirectory := filepath.Join(project, ".git")
	if err := os.Mkdir(gitDirectory, 0o700); err != nil {
		t.Fatal(err)
	}
	got, err := DiscoverGitMetadata(project, GitModeDenied)
	if err != nil {
		t.Fatal(err)
	}
	want := GitMetadata{RootKind: GitRootDirectory, VisibleGitPath: gitDirectory, GitDirectory: gitDirectory}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("metadata = %#v, want %#v", got, want)
	}
}

func TestGitLinkedWorktreeClassifiesExternalTargets(t *testing.T) {
	for _, test := range []struct {
		mode        GitMode
		disposition GitTargetDisposition
	}{
		{mode: GitModeAllowed, disposition: GitTargetDispositionWritable},
		{mode: GitModeDenied, disposition: GitTargetDispositionDeny},
	} {
		t.Run(string(test.mode), func(t *testing.T) {
			root := t.TempDir()
			project := filepath.Join(root, "project")
			gitDirectory := filepath.Join(root, "metadata", "worktrees", "project")
			commonDirectory := filepath.Join(root, "metadata")
			for _, path := range []string{project, gitDirectory} {
				if err := os.MkdirAll(path, 0o700); err != nil {
					t.Fatal(err)
				}
			}
			writeTestFile(t, filepath.Join(project, ".git"), "gitdir: ../metadata/worktrees/project\n")
			writeTestFile(t, filepath.Join(gitDirectory, "commondir"), "../..\n")

			got, err := DiscoverGitMetadata(project, test.mode)
			if err != nil {
				t.Fatal(err)
			}
			want := GitMetadata{
				RootKind:        GitRootFile,
				VisibleGitPath:  filepath.Join(project, ".git"),
				GitDirectory:    gitDirectory,
				CommonDirectory: commonDirectory,
				ExternalTargets: []GitTarget{{Path: gitDirectory, Disposition: test.disposition}, {Path: commonDirectory, Disposition: test.disposition}},
			}
			if !reflect.DeepEqual(got, want) {
				t.Fatalf("metadata = %#v, want %#v", got, want)
			}
		})
	}
}

func TestGitDeduplicatesEqualExternalDirectories(t *testing.T) {
	root := t.TempDir()
	project := filepath.Join(root, "project")
	gitDirectory := filepath.Join(root, "metadata")
	for _, path := range []string{project, gitDirectory} {
		if err := os.MkdirAll(path, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	writeTestFile(t, filepath.Join(project, ".git"), "gitdir: ../metadata")
	writeTestFile(t, filepath.Join(gitDirectory, "commondir"), ".")
	got, err := DiscoverGitMetadata(project, GitModeAllowed)
	if err != nil {
		t.Fatal(err)
	}
	want := []GitTarget{{Path: gitDirectory, Disposition: GitTargetDispositionWritable}}
	if !reflect.DeepEqual(got.ExternalTargets, want) {
		t.Fatalf("external targets = %#v, want %#v", got.ExternalTargets, want)
	}
}

func TestGitRejectsMalformedOrUnresolvedMetadata(t *testing.T) {
	tests := []struct {
		name    string
		prepare func(*testing.T, string)
		want    string
	}{
		{name: "git symlink", prepare: func(t *testing.T, project string) { mustSymlink(t, project, filepath.Join(project, ".git")) }, want: "expected a directory or regular file"},
		{name: "malformed git file", prepare: func(t *testing.T, project string) {
			writeTestFile(t, filepath.Join(project, ".git"), "not git metadata")
		}, want: "gitdir"},
		{name: "extra git record", prepare: func(t *testing.T, project string) {
			writeTestFile(t, filepath.Join(project, ".git"), "gitdir: one\ngitdir: two")
		}, want: "exactly one"},
		{name: "oversized git file", prepare: func(t *testing.T, project string) {
			writeTestFile(t, filepath.Join(project, ".git"), strings.Repeat("x", maximumGitMetadataSize+1))
		}, want: "exceeds"},
		{name: "missing git directory", prepare: func(t *testing.T, project string) {
			writeTestFile(t, filepath.Join(project, ".git"), "gitdir: missing")
		}, want: "resolve Git directory"},
		{name: "common symlink", prepare: prepareCommonSymlink, want: "expected a regular file"},
		{name: "empty common", prepare: func(t *testing.T, project string) { prepareCommon(t, project, " \n") }, want: "exactly one"},
		{name: "extra common record", prepare: func(t *testing.T, project string) { prepareCommon(t, project, "../common\nother") }, want: "exactly one"},
		{name: "missing common directory", prepare: func(t *testing.T, project string) { prepareCommon(t, project, "../missing") }, want: "resolve Git common directory"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			project := t.TempDir()
			test.prepare(t, project)
			got, err := DiscoverGitMetadata(project, GitModeAllowed)
			if err == nil || !reflect.DeepEqual(got, GitMetadata{}) || !strings.Contains(err.Error(), test.want) {
				t.Fatalf("metadata = %#v, error = %v, want %q", got, err, test.want)
			}
		})
	}
}

func TestGitRejectsInvalidProjectAndMode(t *testing.T) {
	project := t.TempDir()
	link := filepath.Join(filepath.Dir(project), "project-link")
	if err := os.Symlink(project, link); err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		name, project string
		mode          GitMode
	}{
		{name: "relative", project: ".", mode: GitModeAllowed},
		{name: "noncanonical", project: link, mode: GitModeAllowed},
		{name: "unsupported mode", project: project, mode: "maybe"},
	} {
		t.Run(test.name, func(t *testing.T) {
			got, err := DiscoverGitMetadata(test.project, test.mode)
			if err == nil || !reflect.DeepEqual(got, GitMetadata{}) {
				t.Fatalf("metadata = %#v, error = %v", got, err)
			}
		})
	}
}

func prepareCommon(t *testing.T, project, content string) {
	t.Helper()
	gitDirectory := filepath.Join(filepath.Dir(project), filepath.Base(project)+"-git")
	if err := os.MkdirAll(gitDirectory, 0o700); err != nil {
		t.Fatal(err)
	}
	writeTestFile(t, filepath.Join(project, ".git"), "gitdir: "+gitDirectory)
	writeTestFile(t, filepath.Join(gitDirectory, "commondir"), content)
}

func prepareCommonSymlink(t *testing.T, project string) {
	t.Helper()
	gitDirectory := filepath.Join(filepath.Dir(project), filepath.Base(project)+"-git")
	if err := os.MkdirAll(gitDirectory, 0o700); err != nil {
		t.Fatal(err)
	}
	writeTestFile(t, filepath.Join(project, ".git"), "gitdir: "+gitDirectory)
	mustSymlink(t, gitDirectory, filepath.Join(gitDirectory, "commondir"))
}

func mustSymlink(t *testing.T, target, link string) {
	t.Helper()
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
}

func writeTestFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}
