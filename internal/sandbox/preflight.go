package sandbox

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
)

const minimumBubblewrapVersion = "0.11.0"

var bubblewrapVersionPattern = regexp.MustCompile(`(?m)^bubblewrap ([0-9]+)\.([0-9]+)\.([0-9]+)(?:[-+][0-9A-Za-z.-]+)?(?:\s.*)?$`)

type PreflightResult struct {
	BubblewrapExecutable string
	CodexExecutable      string
	CodexHome            string
}

type preflightDependencies struct {
	lookPath    func(string) (string, error)
	run         func(string, ...string) ([]byte, error)
	lookupEnv   func(string) (string, bool)
	userHomeDir func() (string, error)
}

// CheckPreflight verifies the host prerequisites required to construct a sandbox.
func CheckPreflight() (PreflightResult, error) {
	return checkPreflight(preflightDependencies{
		lookPath: exec.LookPath,
		run: func(executable string, args ...string) ([]byte, error) {
			return exec.Command(executable, args...).CombinedOutput()
		},
		lookupEnv:   os.LookupEnv,
		userHomeDir: os.UserHomeDir,
	})
}

func checkPreflight(dependencies preflightDependencies) (PreflightResult, error) {
	bubblewrapExecutable, err := resolveExecutable(dependencies.lookPath, "bwrap", "Bubblewrap")
	if err != nil {
		return PreflightResult{}, err
	}
	output, err := dependencies.run(bubblewrapExecutable, "--version")
	if err != nil {
		return PreflightResult{}, fmt.Errorf("check Bubblewrap version: run %s --version: %w", bubblewrapExecutable, err)
	}
	if err := validateBubblewrapVersion(string(output)); err != nil {
		return PreflightResult{}, err
	}

	codexExecutable, err := resolveExecutable(dependencies.lookPath, "codex", "Codex")
	if err != nil {
		return PreflightResult{}, err
	}
	codexHome, err := resolveCodexHome(dependencies)
	if err != nil {
		return PreflightResult{}, err
	}

	return PreflightResult{
		BubblewrapExecutable: bubblewrapExecutable,
		CodexExecutable:      codexExecutable,
		CodexHome:            codexHome,
	}, nil
}

func resolveExecutable(lookPath func(string) (string, error), name, dependencyName string) (string, error) {
	path, err := lookPath(name)
	if err != nil {
		return "", fmt.Errorf("find %s executable: %w", dependencyName, err)
	}
	if path == "" || !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return "", fmt.Errorf("find %s executable: resolved path %q must be a clean absolute path", dependencyName, path)
	}
	canonical, err := filepath.EvalSymlinks(path)
	if err != nil {
		return "", fmt.Errorf("resolve %s executable %s: %w", dependencyName, path, err)
	}
	if !filepath.IsAbs(canonical) || filepath.Clean(canonical) != canonical {
		return "", fmt.Errorf("resolve %s executable %s: canonical path %q must be a clean absolute path", dependencyName, path, canonical)
	}
	return canonical, nil
}

func validateBubblewrapVersion(output string) error {
	matches := bubblewrapVersionPattern.FindStringSubmatch(strings.TrimSpace(output))
	if matches == nil {
		return fmt.Errorf("check Bubblewrap version: malformed output %q", strings.TrimSpace(output))
	}
	version := [3]int{}
	for index := range version {
		component, err := strconv.Atoi(matches[index+1])
		if err != nil {
			return fmt.Errorf("check Bubblewrap version: parse component %q: %w", matches[index+1], err)
		}
		version[index] = component
	}
	minimum := [3]int{0, 11, 0}
	if version[0] < minimum[0] ||
		(version[0] == minimum[0] && version[1] < minimum[1]) ||
		(version[0] == minimum[0] && version[1] == minimum[1] && version[2] < minimum[2]) {
		return fmt.Errorf("check Bubblewrap version: bubblewrap %s or newer is required; found %d.%d.%d", minimumBubblewrapVersion, version[0], version[1], version[2])
	}
	return nil
}

func resolveCodexHome(dependencies preflightDependencies) (string, error) {
	codexHome, isSet := dependencies.lookupEnv("CODEX_HOME")
	if !isSet || codexHome == "" {
		home, err := dependencies.userHomeDir()
		if err != nil {
			return "", fmt.Errorf("find Codex state: find user home: %w", err)
		}
		if !filepath.IsAbs(home) || filepath.Clean(home) != home {
			return "", fmt.Errorf("find Codex state: user home %q must be a clean absolute path", home)
		}
		codexHome = filepath.Join(home, ".codex")
	}
	if !filepath.IsAbs(codexHome) || filepath.Clean(codexHome) != codexHome {
		return "", fmt.Errorf("find Codex state %q: path must be a clean absolute path", codexHome)
	}
	canonical, err := filepath.EvalSymlinks(codexHome)
	if err != nil {
		return "", fmt.Errorf("find Codex state %s: %w", codexHome, err)
	}
	info, err := os.Stat(canonical)
	if err != nil {
		return "", fmt.Errorf("find Codex state %s: %w", codexHome, err)
	}
	if !info.IsDir() {
		return "", fmt.Errorf("find Codex state %s: not a directory", codexHome)
	}
	if !filepath.IsAbs(canonical) || filepath.Clean(canonical) != canonical {
		return "", fmt.Errorf("find Codex state %s: canonical path %q must be a clean absolute path", codexHome, canonical)
	}
	return canonical, nil
}
