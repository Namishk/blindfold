package policy

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

type EnvironmentLookup func(string) (string, bool)

func ResolvePath(rule PathRule, policyDirectory, homeDirectory string, lookupEnvironment EnvironmentLookup) (ResolvedPathRule, error) {
	expandedPath, err := expandPath(rule.Path, homeDirectory, lookupEnvironment)
	if err != nil {
		return ResolvedPathRule{}, fmt.Errorf("expand path %q: %w", rule.Path, err)
	}

	absolutePath := expandedPath
	if !filepath.IsAbs(absolutePath) {
		absolutePath = filepath.Join(policyDirectory, absolutePath)
	}
	absolutePath, err = filepath.Abs(filepath.Clean(absolutePath))
	if err != nil {
		return ResolvedPathRule{}, fmt.Errorf("make path absolute %q: %w", absolutePath, err)
	}
	absolutePath = filepath.Clean(absolutePath)

	canonicalPath, err := filepath.EvalSymlinks(absolutePath)
	if err != nil {
		if os.IsNotExist(err) {
			return ResolvedPathRule{
				Rule:         rule,
				AbsolutePath: absolutePath,
			}, nil
		}
		return ResolvedPathRule{}, fmt.Errorf("evaluate symlinks %s: %w", absolutePath, err)
	}
	canonicalPath, err = filepath.Abs(filepath.Clean(canonicalPath))
	if err != nil {
		return ResolvedPathRule{}, fmt.Errorf("make canonical path absolute %q: %w", canonicalPath, err)
	}

	return ResolvedPathRule{
		Rule:          rule,
		AbsolutePath:  absolutePath,
		CanonicalPath: filepath.Clean(canonicalPath),
	}, nil
}

func expandPath(path, homeDirectory string, lookupEnvironment EnvironmentLookup) (string, error) {
	if path == "~" || strings.HasPrefix(path, "~/") {
		if homeDirectory == "" {
			return "", fmt.Errorf("home directory is unresolved")
		}
		if !filepath.IsAbs(homeDirectory) {
			return "", fmt.Errorf("home directory %q is not absolute", homeDirectory)
		}
		if path == "~" {
			return filepath.Clean(homeDirectory), nil
		}
		return filepath.Join(filepath.Clean(homeDirectory), path[2:]), nil
	}
	if strings.HasPrefix(path, "~") {
		return "", fmt.Errorf("unsupported home expansion")
	}
	if strings.Contains(path, "$(") {
		return "", fmt.Errorf("shell syntax is unsupported")
	}

	if name, isVariable, err := environmentName(path); err != nil {
		return "", err
	} else if isVariable {
		if lookupEnvironment == nil {
			return "", fmt.Errorf("environment variable %s is unresolved", name)
		}
		value, found := lookupEnvironment(name)
		if !found || value == "" {
			return "", fmt.Errorf("environment variable %s is unresolved", name)
		}
		if !filepath.IsAbs(value) {
			return "", fmt.Errorf("environment variable %s value %q is not absolute", name, value)
		}
		return filepath.Clean(value), nil
	}

	if strings.Contains(path, "$") {
		return "", fmt.Errorf("embedded environment expansion is unsupported")
	}
	if strings.ContainsAny(path, "*?[]") {
		return "", fmt.Errorf("glob syntax is unsupported")
	}
	if strings.ContainsAny(path, "{}") {
		return "", fmt.Errorf("brace syntax is unsupported")
	}
	if strings.ContainsAny(path, ";|<>`&()\\\"'\n\r") {
		return "", fmt.Errorf("shell syntax is unsupported")
	}
	return path, nil
}

func environmentName(path string) (string, bool, error) {
	if !strings.HasPrefix(path, "$") {
		return "", false, nil
	}

	name := path[1:]
	if strings.HasPrefix(name, "{") {
		if !strings.HasSuffix(name, "}") || len(name) < 3 {
			return "", false, fmt.Errorf("unsupported environment expansion")
		}
		name = name[1 : len(name)-1]
	}
	if !isEnvironmentName(name) {
		return "", false, fmt.Errorf("unsupported environment expansion")
	}
	return name, true, nil
}

func isEnvironmentName(name string) bool {
	if name == "" || !isASCIILetterOrUnderscore(name[0]) {
		return false
	}
	for index := 1; index < len(name); index++ {
		character := name[index]
		if !isASCIILetterOrUnderscore(character) && (character < '0' || character > '9') {
			return false
		}
	}
	return true
}

func isASCIILetterOrUnderscore(character byte) bool {
	return character == '_' || character >= 'a' && character <= 'z' || character >= 'A' && character <= 'Z'
}
