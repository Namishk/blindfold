package main

import (
	"fmt"
	"io"
	"os"
	"runtime"

	"blindfold/internal/policy"
)

var buildVersion = "dev"

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		writeUsage(stderr)
		return 2
	}

	switch args[0] {
	case "help", "-h", "--help":
		writeUsage(stdout)
		return 0
	case "version":
		if len(args) != 1 {
			fmt.Fprintln(stderr, "blind: version does not accept arguments")
			return 2
		}

		fmt.Fprintf(stdout, "blind %s (%s, policy version %d)\n", buildVersion, runtime.Version(), policy.CurrentVersion)
		return 0
	default:
		fmt.Fprintf(stderr, "blind: unknown command %q\n", args[0])
		writeUsage(stderr)
		return 2
	}
}

func writeUsage(output io.Writer) {
	fmt.Fprint(output, `Usage:
  blind init [project]
  blind codex [arguments...]
  blind explain
  blind dry-run [codex arguments...]
  blind version

Blindfold runs Codex with repository-selected paths made inaccessible.
`)
}
