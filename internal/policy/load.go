package policy

import (
	"errors"
	"fmt"
	"os"
	"strings"

	"github.com/BurntSushi/toml"
)

type rawPolicy struct {
	Version  *int          `toml:"version"`
	Paths    []rawPathRule `toml:"paths"`
	Settings rawSettings   `toml:"settings"`
}

type rawSettings struct {
	Network    string `toml:"network"`
	GitHistory string `toml:"git_history"`
}

type rawPathRule struct {
	Path     *string `toml:"path"`
	Access   *string `toml:"access"`
	Optional bool    `toml:"optional"`
	Reason   string  `toml:"reason"`
}

func Load(path string) (Policy, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return Policy{}, fmt.Errorf("inspect policy %s: %w", path, err)
	}
	if !info.Mode().IsRegular() {
		return Policy{}, fmt.Errorf("inspect policy %s: policy must be a regular file", path)
	}

	file, err := os.Open(path)
	if err != nil {
		return Policy{}, fmt.Errorf("open policy %s: %w", path, err)
	}

	var raw rawPolicy
	metadata, decodeErr := toml.NewDecoder(file).Decode(&raw)
	closeErr := file.Close()
	if decodeErr != nil || closeErr != nil {
		var operationErrors []error
		if decodeErr != nil {
			operationErrors = append(operationErrors, fmt.Errorf("decode policy %s: %w", path, decodeErr))
		}
		if closeErr != nil {
			operationErrors = append(operationErrors, fmt.Errorf("close policy %s: %w", path, closeErr))
		}
		return Policy{}, errors.Join(operationErrors...)
	}
	if undecoded := metadata.Undecoded(); len(undecoded) > 0 {
		fields := make([]string, len(undecoded))
		for index, key := range undecoded {
			fields[index] = key.String()
		}
		return Policy{}, fmt.Errorf("decode policy %s: unknown fields: %s", path, strings.Join(fields, ", "))
	}

	policy, err := validate(raw)
	if err != nil {
		return Policy{}, fmt.Errorf("validate policy %s: %w", path, err)
	}
	return policy, nil
}

func validate(raw rawPolicy) (Policy, error) {
	if raw.Version == nil {
		return Policy{}, fmt.Errorf("version is required")
	}
	if *raw.Version != CurrentVersion {
		return Policy{}, fmt.Errorf("version %d is unsupported; want %d", *raw.Version, CurrentVersion)
	}

	policy := Policy{
		Version:  *raw.Version,
		Paths:    make([]PathRule, len(raw.Paths)),
		Settings: Settings{Network: NetworkShared, GitHistory: GitHistoryVisible},
	}
	if raw.Settings.Network != "" {
		policy.Settings.Network = NetworkAccess(raw.Settings.Network)
	}
	if policy.Settings.Network != NetworkShared && policy.Settings.Network != NetworkIsolated {
		return Policy{}, fmt.Errorf("settings.network %q is unsupported", policy.Settings.Network)
	}
	if raw.Settings.GitHistory != "" {
		policy.Settings.GitHistory = GitHistory(raw.Settings.GitHistory)
	}
	if policy.Settings.GitHistory != GitHistoryVisible && policy.Settings.GitHistory != GitHistoryHidden {
		return Policy{}, fmt.Errorf("settings.git_history %q is unsupported", policy.Settings.GitHistory)
	}
	for index, rawRule := range raw.Paths {
		rule, err := validatePathRule(rawRule)
		if err != nil {
			return Policy{}, fmt.Errorf("paths[%d]: %w", index, err)
		}
		policy.Paths[index] = rule
	}
	return policy, nil
}

func validatePathRule(raw rawPathRule) (PathRule, error) {
	if raw.Path == nil {
		return PathRule{}, fmt.Errorf("path is required")
	}
	if *raw.Path == "" {
		return PathRule{}, fmt.Errorf("path must not be empty")
	}
	if strings.IndexByte(*raw.Path, 0) >= 0 {
		return PathRule{}, fmt.Errorf("path must not contain a NUL byte")
	}
	if raw.Access == nil {
		return PathRule{}, fmt.Errorf("access is required")
	}

	access := Access(*raw.Access)
	switch access {
	case AccessDeny, AccessReadOnly, AccessReadWrite:
	default:
		return PathRule{}, fmt.Errorf("access %q is unsupported", access)
	}

	return PathRule{
		Path:     *raw.Path,
		Access:   access,
		Optional: raw.Optional,
		Reason:   raw.Reason,
	}, nil
}
