package sandbox

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// ValidateCodexArgs returns an unchanged copy after validating every Codex
// working-directory option against the canonical project root.
func ValidateCodexArgs(args []string, originalWorkingDirectory, projectRoot string) ([]string, error) {
	if err := validateCanonicalDirectory("original working directory", originalWorkingDirectory); err != nil {
		return nil, err
	}
	if err := validateCanonicalDirectory("project root", projectRoot); err != nil {
		return nil, err
	}

	for index := 0; index < len(args); index++ {
		argument := args[index]
		if argument == "--" {
			break
		}

		var directory string
		switch {
		case argument == "-C" || argument == "--cd":
			if index+1 == len(args) || args[index+1] == "" {
				return nil, fmt.Errorf("validate Codex arguments: %s requires a non-empty directory", argument)
			}
			index++
			directory = args[index]
		case strings.HasPrefix(argument, "-C="):
			directory = strings.TrimPrefix(argument, "-C=")
		case strings.HasPrefix(argument, "-C") && len(argument) > len("-C"):
			directory = strings.TrimPrefix(argument, "-C")
		case strings.HasPrefix(argument, "--cd="):
			directory = strings.TrimPrefix(argument, "--cd=")
		default:
			continue
		}

		if directory == "" {
			return nil, fmt.Errorf("validate Codex arguments: %s requires a non-empty directory", argument)
		}
		if err := validateCodexDirectory(directory, originalWorkingDirectory, projectRoot); err != nil {
			return nil, err
		}
	}

	return append([]string(nil), args...), nil
}

func validateCanonicalDirectory(name, path string) error {
	if path == "" || !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return fmt.Errorf("validate Codex arguments: %s %q must be a clean absolute path", name, path)
	}
	canonical, err := filepath.EvalSymlinks(path)
	if err != nil {
		return fmt.Errorf("validate Codex arguments: resolve %s %s: %w", name, path, err)
	}
	if canonical != path {
		return fmt.Errorf("validate Codex arguments: %s %s is not canonical; resolved to %s", name, path, canonical)
	}
	info, err := os.Stat(path)
	if err != nil {
		return fmt.Errorf("validate Codex arguments: inspect %s %s: %w", name, path, err)
	}
	if !info.IsDir() {
		return fmt.Errorf("validate Codex arguments: %s %s is not a directory", name, path)
	}
	return nil
}

func validateCodexDirectory(directory, originalWorkingDirectory, projectRoot string) error {
	resolved := directory
	if !filepath.IsAbs(resolved) {
		resolved = filepath.Join(originalWorkingDirectory, resolved)
	}
	abs, err := filepath.Abs(filepath.Clean(resolved))
	if err != nil {
		return fmt.Errorf("validate Codex directory %q: resolve absolute path: %w", directory, err)
	}
	canonical, err := filepath.EvalSymlinks(abs)
	if err != nil {
		return fmt.Errorf("validate Codex directory %q: %w", directory, err)
	}
	info, err := os.Stat(canonical)
	if err != nil {
		return fmt.Errorf("validate Codex directory %q: inspect %s: %w", directory, canonical, err)
	}
	if !info.IsDir() {
		return fmt.Errorf("validate Codex directory %q: %s is not a directory", directory, canonical)
	}
	relative, err := filepath.Rel(projectRoot, canonical)
	if err != nil {
		return fmt.Errorf("validate Codex directory %q against project root %s: %w", directory, projectRoot, err)
	}
	if relative == ".." || strings.HasPrefix(relative, ".."+string(filepath.Separator)) || filepath.IsAbs(relative) {
		return fmt.Errorf("validate Codex directory %q: resolved target %s is outside project root %s", directory, canonical, projectRoot)
	}
	return nil
}
