package policy

import (
	"fmt"
	"os"
	"path/filepath"
)

const policyFilename = ".blindfold.toml"

func Find(startDirectory string) (string, string, error) {
	return find(startDirectory, string(filepath.Separator))
}

func find(startDirectory, stopDirectory string) (string, string, error) {
	directory := filepath.Clean(startDirectory)
	for {
		policyPath := filepath.Join(directory, policyFilename)
		info, err := os.Lstat(policyPath)
		if err == nil {
			if !info.Mode().IsRegular() {
				return "", "", fmt.Errorf("inspect policy %s: policy must be a regular file", policyPath)
			}
			return policyPath, directory, nil
		}
		if !os.IsNotExist(err) {
			return "", "", fmt.Errorf("inspect policy %s: %w", policyPath, err)
		}

		parent := filepath.Dir(directory)
		if directory == stopDirectory || parent == directory {
			return "", "", fmt.Errorf("find policy from %s: %s not found", startDirectory, policyFilename)
		}
		directory = parent
	}
}
