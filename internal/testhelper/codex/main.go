// Command codex is a deliberately small fake Codex process for sandbox tests.
package main

import (
	"fmt"
	"os"
	"os/exec"
)

func main() {
	if len(os.Args) < 3 || os.Args[1] != "--dangerously-bypass-approvals-and-sandbox" {
		fmt.Fprintln(os.Stderr, "usage: codex --dangerously-bypass-approvals-and-sandbox command [args...]")
		os.Exit(2)
	}
	command := exec.Command(os.Args[2], os.Args[3:]...)
	command.Stdin = os.Stdin
	command.Stdout = os.Stdout
	command.Stderr = os.Stderr
	if err := command.Run(); err != nil {
		if exitError, ok := err.(*exec.ExitError); ok {
			os.Exit(exitError.ExitCode())
		}
		fmt.Fprintf(os.Stderr, "run attacker payload: %v\n", err)
		os.Exit(127)
	}
}
