package sandbox

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

const maximumGitMetadataSize = 64 * 1024

type GitMode string

const (
	GitModeAllowed GitMode = "allowed"
	GitModeDenied  GitMode = "denied"
)

type GitTargetDisposition string

const (
	GitTargetDispositionWritable GitTargetDisposition = "writable"
	GitTargetDispositionDeny     GitTargetDisposition = "deny"
)

type GitRootKind string

const (
	GitRootAbsent    GitRootKind = "absent"
	GitRootDirectory GitRootKind = "directory"
	GitRootFile      GitRootKind = "file"
)

type GitTarget struct {
	Path        string
	Disposition GitTargetDisposition
}

type GitMetadata struct {
	RootKind        GitRootKind
	VisibleGitPath  string
	GitDirectory    string
	CommonDirectory string
	ExternalTargets []GitTarget
}

func DiscoverGitMetadata(projectRoot string, mode GitMode) (GitMetadata, error) {
	if err := validateCanonicalGitDirectory(projectRoot, "project root"); err != nil {
		return GitMetadata{}, err
	}
	disposition, err := gitDisposition(mode)
	if err != nil {
		return GitMetadata{}, err
	}

	visibleGitPath := filepath.Join(projectRoot, ".git")
	info, err := os.Lstat(visibleGitPath)
	if errors.Is(err, os.ErrNotExist) {
		return GitMetadata{RootKind: GitRootAbsent, VisibleGitPath: visibleGitPath}, nil
	}
	if err != nil {
		return GitMetadata{}, fmt.Errorf("inspect Git metadata %s: %w", visibleGitPath, err)
	}

	if info.IsDir() {
		if err := validateCanonicalGitDirectory(visibleGitPath, "Git directory"); err != nil {
			return GitMetadata{}, err
		}
		return GitMetadata{RootKind: GitRootDirectory, VisibleGitPath: visibleGitPath, GitDirectory: visibleGitPath}, nil
	}
	if !info.Mode().IsRegular() {
		return GitMetadata{}, fmt.Errorf("inspect Git metadata %s: expected a directory or regular file", visibleGitPath)
	}

	record, err := readSingleGitRecord(visibleGitPath)
	if err != nil {
		return GitMetadata{}, err
	}
	const prefix = "gitdir:"
	if !strings.HasPrefix(record, prefix) || strings.TrimSpace(strings.TrimPrefix(record, prefix)) == "" {
		return GitMetadata{}, fmt.Errorf("parse Git metadata %s: expected exactly one gitdir: <path> record", visibleGitPath)
	}
	gitDirectory, err := resolveGitDirectory(projectRoot, strings.TrimSpace(strings.TrimPrefix(record, prefix)), "Git directory")
	if err != nil {
		return GitMetadata{}, err
	}

	commonDirectory, err := discoverCommonDirectory(gitDirectory)
	if err != nil {
		return GitMetadata{}, err
	}
	metadata := GitMetadata{
		RootKind:        GitRootFile,
		VisibleGitPath:  visibleGitPath,
		GitDirectory:    gitDirectory,
		CommonDirectory: commonDirectory,
	}
	seen := make(map[string]struct{}, 2)
	for _, path := range []string{gitDirectory, commonDirectory} {
		if path == "" || isPathWithin(projectRoot, path) {
			continue
		}
		if _, exists := seen[path]; exists {
			continue
		}
		seen[path] = struct{}{}
		metadata.ExternalTargets = append(metadata.ExternalTargets, GitTarget{Path: path, Disposition: disposition})
	}
	return metadata, nil
}

func gitDisposition(mode GitMode) (GitTargetDisposition, error) {
	switch mode {
	case GitModeAllowed:
		return GitTargetDispositionWritable, nil
	case GitModeDenied:
		return GitTargetDispositionDeny, nil
	default:
		return "", fmt.Errorf("discover Git metadata: unsupported Git mode %q", mode)
	}
}

func discoverCommonDirectory(gitDirectory string) (string, error) {
	path := filepath.Join(gitDirectory, "commondir")
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return "", nil
	}
	if err != nil {
		return "", fmt.Errorf("inspect Git common metadata %s: %w", path, err)
	}
	if !info.Mode().IsRegular() {
		return "", fmt.Errorf("inspect Git common metadata %s: expected a regular file", path)
	}
	record, err := readSingleGitRecord(path)
	if err != nil {
		return "", err
	}
	if record == "" {
		return "", fmt.Errorf("parse Git metadata %s: expected exactly one non-empty path record", path)
	}
	return resolveGitDirectory(gitDirectory, record, "Git common directory")
}

func readSingleGitRecord(path string) (string, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return "", fmt.Errorf("inspect Git metadata file %s: %w", path, err)
	}
	if !info.Mode().IsRegular() {
		return "", fmt.Errorf("inspect Git metadata file %s: expected a regular file", path)
	}
	if info.Size() > maximumGitMetadataSize {
		return "", fmt.Errorf("read Git metadata file %s: exceeds %d bytes", path, maximumGitMetadataSize)
	}
	file, err := os.Open(path)
	if err != nil {
		return "", fmt.Errorf("open Git metadata file %s: %w", path, err)
	}
	content, readErr := io.ReadAll(io.LimitReader(file, maximumGitMetadataSize+1))
	closeErr := file.Close()
	if readErr != nil || closeErr != nil {
		var operationErrors []error
		if readErr != nil {
			operationErrors = append(operationErrors, fmt.Errorf("read Git metadata file %s: %w", path, readErr))
		}
		if closeErr != nil {
			operationErrors = append(operationErrors, fmt.Errorf("close Git metadata file %s: %w", path, closeErr))
		}
		return "", errors.Join(operationErrors...)
	}
	if len(content) > maximumGitMetadataSize {
		return "", fmt.Errorf("read Git metadata file %s: exceeds %d bytes", path, maximumGitMetadataSize)
	}
	record := strings.TrimSpace(string(content))
	if record == "" || strings.ContainsAny(record, "\r\n") {
		return "", fmt.Errorf("parse Git metadata %s: expected exactly one non-empty record", path)
	}
	return record, nil
}

func resolveGitDirectory(base, requested, name string) (string, error) {
	path := requested
	if !filepath.IsAbs(path) {
		path = filepath.Join(base, path)
	}
	path = filepath.Clean(path)
	canonical, err := filepath.EvalSymlinks(path)
	if err != nil {
		return "", fmt.Errorf("resolve %s %s: %w", name, path, err)
	}
	if err := validateCanonicalGitDirectory(canonical, name); err != nil {
		return "", err
	}
	return canonical, nil
}

func validateCanonicalGitDirectory(path, name string) error {
	if path == "" || !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return fmt.Errorf("discover Git metadata: %s %q must be a clean absolute path", name, path)
	}
	canonical, err := filepath.EvalSymlinks(path)
	if err != nil {
		return fmt.Errorf("resolve %s %s: %w", name, path, err)
	}
	if canonical != path {
		return fmt.Errorf("resolve %s %s: path is not canonical; resolved to %s", name, path, canonical)
	}
	info, err := os.Stat(path)
	if err != nil {
		return fmt.Errorf("inspect %s %s: %w", name, path, err)
	}
	if !info.IsDir() {
		return fmt.Errorf("inspect %s %s: not a directory", name, path)
	}
	return nil
}

func isPathWithin(root, target string) bool {
	relative, err := filepath.Rel(root, target)
	return err == nil && !filepath.IsAbs(relative) && relative != ".." && !strings.HasPrefix(relative, ".."+string(filepath.Separator))
}
