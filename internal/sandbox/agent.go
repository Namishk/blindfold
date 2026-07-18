package sandbox

import (
	"fmt"
	"strings"
)

func ValidateClaudeArgs(args []string, workingDirectory, projectRoot string) ([]string, error) {
	if _, err := ValidateCodexArgs(nil, workingDirectory, projectRoot); err != nil {
		return nil, err
	}
	for index := 0; index < len(args); index++ {
		argument := args[index]
		if argument == "--" {
			break
		}
		if argument == "--add-dir" {
			if index+1 == len(args) || args[index+1] == "" {
				return nil, fmt.Errorf("validate Claude Code arguments: --add-dir requires a non-empty directory")
			}
			index++
			if _, err := ValidateCodexArgs([]string{"--cd", args[index]}, workingDirectory, projectRoot); err != nil {
				return nil, fmt.Errorf("validate Claude Code --add-dir: %w", err)
			}
		}
	}
	return append([]string(nil), args...), nil
}

func ValidateOpenCodeArgs(args []string, workingDirectory, projectRoot string) ([]string, error) {
	if _, err := ValidateCodexArgs(nil, workingDirectory, projectRoot); err != nil {
		return nil, err
	}
	for index := 0; index < len(args); index++ {
		argument := args[index]
		if argument == "--" {
			break
		}
		if argument == "--dir" || argument == "--cwd" {
			if index+1 == len(args) || args[index+1] == "" {
				return nil, fmt.Errorf("validate OpenCode arguments: %s requires a non-empty directory", argument)
			}
			index++
			if _, err := ValidateCodexArgs([]string{"--cd", args[index]}, workingDirectory, projectRoot); err != nil {
				return nil, fmt.Errorf("validate OpenCode %s: %w", argument, err)
			}
			continue
		}
		if strings.HasPrefix(argument, "--dir=") || strings.HasPrefix(argument, "--cwd=") {
			directory := strings.SplitN(argument, "=", 2)[1]
			if _, err := ValidateCodexArgs([]string{"--cd", directory}, workingDirectory, projectRoot); err != nil {
				return nil, fmt.Errorf("validate OpenCode directory: %w", err)
			}
		}
	}
	return append([]string(nil), args...), nil
}
