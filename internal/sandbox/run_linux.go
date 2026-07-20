//go:build linux

package sandbox

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"syscall"

	"golang.org/x/sys/unix"
)

type execFunction func(string, []string, []string) error

// Run replaces the current process with the complete Bubblewrap plan.
func Run(plan Plan) error {
	return runPlan(plan, syscall.Exec)
}

func runPlan(plan Plan, exec execFunction) error {
	if err := validateRunPlan(plan); err != nil {
		return err
	}

	targetCount := len(plan.ExtraFiles)
	minimumTemporaryFD := 3 + targetCount
	sources := make([]int, 0, targetCount)
	backups := make([]int, targetCount)
	for index := range backups {
		backups[index] = -1
	}
	cleanup := func(cause error, restore bool) error {
		errList := []error{cause}
		if restore {
			for index, backup := range backups {
				target := 3 + index
				if backup >= 0 {
					if err := unix.Dup3(backup, target, 0); err != nil {
						errList = append(errList, fmt.Errorf("restore descriptor %d: %w", target, err))
					}
					continue
				}
				if err := syscall.Close(target); err != nil && !errors.Is(err, syscall.EBADF) {
					errList = append(errList, fmt.Errorf("close inherited descriptor %d: %w", target, err))
				}
			}
		}
		for _, fd := range append(sources, backups...) {
			if fd < 0 {
				continue
			}
			if err := syscall.Close(fd); err != nil {
				errList = append(errList, fmt.Errorf("close temporary descriptor %d: %w", fd, err))
			}
		}
		return errors.Join(errList...)
	}

	for index, file := range plan.ExtraFiles {
		fd, err := duplicateCloseOnExec(int(file.Fd()), minimumTemporaryFD)
		if err != nil {
			return cleanup(fmt.Errorf("prepare descriptor %d for target %d: %w", file.Fd(), index+3, err), false)
		}
		sources = append(sources, fd)
		minimumTemporaryFD = fd + 1
	}
	for index := range plan.ExtraFiles {
		target := 3 + index
		backup, err := duplicateCloseOnExec(target, minimumTemporaryFD)
		if errors.Is(err, syscall.EBADF) {
			continue
		}
		if err != nil {
			return cleanup(fmt.Errorf("preserve descriptor %d: %w", target, err), false)
		}
		backups[index] = backup
		minimumTemporaryFD = backup + 1
	}
	for index, source := range sources {
		target := 3 + index
		if err := unix.Dup3(source, target, 0); err != nil {
			return cleanup(fmt.Errorf("map descriptor %d to child descriptor %d: %w", source, target, err), true)
		}
	}

	argv := make([]string, 1, len(plan.Args)+1)
	argv[0] = plan.Executable
	argv = append(argv, plan.Args...)
	if err := exec(plan.Executable, argv, os.Environ()); err != nil {
		return cleanup(fmt.Errorf("exec Bubblewrap %s: %w", plan.Executable, err), true)
	}
	return cleanup(fmt.Errorf("exec Bubblewrap %s: exec returned without an error", plan.Executable), true)
}

func duplicateCloseOnExec(fd, minimum int) (int, error) {
	duplicated, _, errno := syscall.Syscall(syscall.SYS_FCNTL, uintptr(fd), uintptr(syscall.F_DUPFD_CLOEXEC), uintptr(minimum))
	if errno != 0 {
		return -1, errno
	}
	return int(duplicated), nil
}

func validateRunPlan(plan Plan) error {
	if plan.Executable == "" || !filepath.IsAbs(plan.Executable) || filepath.Clean(plan.Executable) != plan.Executable {
		return fmt.Errorf("run Bubblewrap plan: executable %q must be a clean absolute path", plan.Executable)
	}
	canonical, err := filepath.EvalSymlinks(plan.Executable)
	if err != nil {
		return fmt.Errorf("run Bubblewrap plan: resolve executable %s: %w", plan.Executable, err)
	}
	if canonical != plan.Executable {
		return fmt.Errorf("run Bubblewrap plan: executable %s is not canonical", plan.Executable)
	}
	if len(plan.Args) == 0 || len(plan.Mounts) == 0 {
		return fmt.Errorf("run Bubblewrap plan: plan is incomplete")
	}
	for index, file := range plan.ExtraFiles {
		if file == nil {
			return fmt.Errorf("run Bubblewrap plan: descriptor %d is nil", index+3)
		}
		if _, err := file.Stat(); err != nil {
			return fmt.Errorf("run Bubblewrap plan: inspect descriptor %d: %w", index+3, err)
		}
	}
	return nil
}
