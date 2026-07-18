package initui

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"unicode/utf8"

	"blindfold/internal/policy"
)

const policyName = ".blindfold.toml"

var ErrCancelled = errors.New("initialization cancelled")

type Process interface {
	LookPath(string) (string, error)
	Run(string, []string, []byte) ([]byte, error)
}

type osProcess struct{}

func (osProcess) LookPath(name string) (string, error) { return exec.LookPath(name) }
func (osProcess) Run(name string, args []string, input []byte) ([]byte, error) {
	command := exec.Command(name, args...)
	command.Stdin = bytes.NewReader(input)
	return command.Output()
}

func Run(project string, input io.Reader, output, warnings io.Writer) error {
	return run(project, input, output, warnings, osProcess{})
}

func run(project string, input io.Reader, output, warnings io.Writer, process Process) error {
	reader := bufio.NewReaderSize(input, 4096)
	root, err := filepath.Abs(project)
	if err != nil {
		return fmt.Errorf("resolve project root %q: %w", project, err)
	}
	root, err = filepath.EvalSymlinks(root)
	if err != nil {
		return fmt.Errorf("resolve project root %s: %w", root, err)
	}
	info, err := os.Stat(root)
	if err != nil {
		return fmt.Errorf("inspect project root %s: %w", root, err)
	}
	if !info.IsDir() {
		return fmt.Errorf("inspect project root %s: not a directory", root)
	}
	destination := filepath.Join(root, policyName)
	if _, err := os.Lstat(destination); err == nil {
		return fmt.Errorf("create policy %s: file already exists", destination)
	} else if !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("inspect policy destination %s: %w", destination, err)
	}
	fd, err := lookPathAny(process, "fd", "fdfind")
	if err != nil {
		return fmt.Errorf("find fd or fdfind executable: %w", err)
	}
	fzf, err := process.LookPath("fzf")
	if err != nil {
		return fmt.Errorf("find fzf executable: %w", err)
	}

	var rules []string
	envInfo, envErr := os.Lstat(filepath.Join(root, ".env"))
	if envErr != nil && !errors.Is(envErr, os.ErrNotExist) {
		return fmt.Errorf("inspect .env: %w", envErr)
	}
	if envErr == nil && (envInfo.Mode().IsRegular() || envInfo.IsDir()) {
		if _, err := fmt.Fprintln(output, "Step 1/5: Protect .env?"); err != nil {
			return fmt.Errorf("write .env prompt: %w", err)
		}
		if _, err := fmt.Fprint(output, "  1. Yes\n  2. No\nSelect [1]: "); err != nil {
			return fmt.Errorf("write .env choices: %w", err)
		}
		protectEnv, err := readYesNoDecision(reader, ".env")
		if err != nil {
			return err
		}
		if protectEnv {
			rules = append(rules, ".env")
		}
	}

	gitignoreInfo, gitignoreErr := os.Lstat(filepath.Join(root, ".gitignore"))
	if gitignoreErr != nil && !errors.Is(gitignoreErr, os.ErrNotExist) {
		return fmt.Errorf("inspect .gitignore: %w", gitignoreErr)
	}
	if gitignoreErr == nil && gitignoreInfo.Mode().IsRegular() {
		ignored, err := listIgnoredPaths(process, fd, root)
		if err != nil {
			return err
		}
		if _, err := fmt.Fprintln(output, "Step 2/5: Protect paths matched by .gitignore?"); err != nil {
			return fmt.Errorf("write .gitignore prompt: %w", err)
		}
		if _, err := fmt.Fprint(output, "  1. Yes (all ignored paths)\n  2. Custom\n  3. Manual (import nothing)\nSelect [3]: "); err != nil {
			return fmt.Errorf("write .gitignore choices: %w", err)
		}
		choice, err := readGitignoreDecision(reader)
		if err != nil {
			return err
		}
		switch choice {
		case gitignoreAll:
			rules = append(rules, ignored...)
		case gitignoreCustom:
			custom, err := pickProjectPaths(process, fzf, root, ignored)
			if err != nil {
				return err
			}
			rules = append(rules, custom...)
		}
	}

	var selected []string
	treeAccess := make(map[string]policy.Access)
	usedTreeBrowser := false
	if inputFile, ok := input.(*os.File); ok && isTerminal(inputFile) {
		usedTreeBrowser = true
		treeSelected, browseErr := browseProjectTree(reader, inputFile, output, root)
		err = browseErr
		for _, rule := range treeSelected {
			selected = append(selected, rule.path)
			treeAccess[rule.path] = rule.access
		}
	} else {
		selected, err = pick(process, fd, fzf, root, warnings)
	}
	if err != nil {
		return err
	}
	if len(selected) == 0 && len(rules) == 0 && !usedTreeBrowser {
		return ErrCancelled
	}

	for _, entry := range selected {
		if usedTreeBrowser {
			absolute, err := selectedProjectPath(root, entry)
			if err != nil {
				return err
			}
			if _, err := os.Lstat(absolute); err != nil {
				return fmt.Errorf("inspect selected path %s: %w", absolute, err)
			}
			continue
		}
		absolute, joinErr := immediateChild(root, entry)
		if joinErr != nil {
			return joinErr
		}
		entryInfo, statErr := os.Stat(absolute)
		if statErr != nil {
			return fmt.Errorf("inspect selected path %s: %w", absolute, statErr)
		}
		if !entryInfo.IsDir() {
			rules = append(rules, entry)
			continue
		}
		children, pickErr := pick(process, fd, fzf, absolute, warnings)
		if pickErr != nil {
			return pickErr
		}
		if len(children) == 0 {
			rules = append(rules, entry)
			continue
		}
		for _, child := range children {
			rules = append(rules, filepath.ToSlash(filepath.Join(entry, child)))
		}
	}

	settings := policy.Settings{Network: policy.NetworkShared, GitHistory: policy.GitHistoryVisible}
	if _, err := fmt.Fprintln(output, "Step 4/5: Allow network access?"); err != nil {
		return fmt.Errorf("write network prompt: %w", err)
	}
	if _, err := fmt.Fprint(output, "  1. Yes (share host network)\n  2. No (isolated network)\nSelect [1]: "); err != nil {
		return fmt.Errorf("write network choices: %w", err)
	}
	allowNetwork, err := readYesNoDecision(reader, "network")
	if err != nil {
		return err
	}
	if !allowNetwork {
		settings.Network = policy.NetworkIsolated
	}

	gitInfo, gitErr := os.Lstat(filepath.Join(root, ".git"))
	if gitErr != nil && !errors.Is(gitErr, os.ErrNotExist) {
		return fmt.Errorf("inspect Git metadata: %w", gitErr)
	}
	if gitErr == nil && (gitInfo.IsDir() || gitInfo.Mode().IsRegular()) {
		if _, err := fmt.Fprintln(output, "Step 5/5: Hide Git history?"); err != nil {
			return fmt.Errorf("write Git history prompt: %w", err)
		}
		if _, err := fmt.Fprint(output, "  1. Yes (Git unavailable inside Blindfold)\n  2. No\nSelect [2]: "); err != nil {
			return fmt.Errorf("write Git history choices: %w", err)
		}
		hideGit, err := readGitDecision(reader)
		if err != nil {
			return err
		}
		if hideGit {
			settings.GitHistory = policy.GitHistoryHidden
			if _, err := fmt.Fprintln(warnings, "blind: warning: hiding Git history disables Git inside Blindfold until mediation exists"); err != nil {
				return fmt.Errorf("write Git warning: %w", err)
			}
		}
	}
	if len(rules) == 0 && len(treeAccess) == 0 && !usedTreeBrowser {
		return ErrCancelled
	}
	rules = uniqueSorted(rules)
	rules, err = compactDeniedPaths(root, rules)
	if err != nil {
		return err
	}
	configuredRules := make([]policy.PathRule, 0, len(rules)+len(treeAccess))
	for _, path := range rules {
		configuredRules = append(configuredRules, policy.PathRule{Path: path, Access: policy.AccessDeny})
	}
	for path, access := range treeAccess {
		wasReplaced := false
		for index := range configuredRules {
			if configuredRules[index].Path == path {
				configuredRules[index].Access = access
				wasReplaced = true
				break
			}
		}
		if !wasReplaced {
			configuredRules = append(configuredRules, policy.PathRule{Path: path, Access: access})
		}
	}
	sort.Slice(configuredRules, func(left, right int) bool { return configuredRules[left].Path < configuredRules[right].Path })
	return createConfiguredPolicy(destination, settings, configuredRules, os.Link)
}

func lookPathAny(process Process, names ...string) (string, error) {
	var lookupErrors []error
	for _, name := range names {
		path, err := process.LookPath(name)
		if err == nil {
			return path, nil
		}
		lookupErrors = append(lookupErrors, fmt.Errorf("%s: %w", name, err))
	}
	return "", errors.Join(lookupErrors...)
}

func compactDeniedPaths(root string, paths []string) ([]string, error) {
	kept := make([]string, 0, len(paths))
	directories := make([]string, 0, len(paths))
	for _, path := range paths {
		absolute := filepath.Join(root, filepath.FromSlash(path))
		isCovered := false
		for _, directory := range directories {
			relative, err := filepath.Rel(directory, absolute)
			if err != nil {
				return nil, fmt.Errorf("compare selected path %s with %s: %w", absolute, directory, err)
			}
			if relative != "." && relative != ".." && !strings.HasPrefix(relative, ".."+string(filepath.Separator)) {
				isCovered = true
				break
			}
		}
		if isCovered {
			continue
		}
		info, err := os.Lstat(absolute)
		if err != nil {
			return nil, fmt.Errorf("inspect selected path %s: %w", absolute, err)
		}
		kept = append(kept, path)
		if info.IsDir() {
			directories = append(directories, absolute)
		}
	}
	return kept, nil
}

func selectedProjectPath(root, entry string) (string, error) {
	if entry == "" || filepath.IsAbs(entry) || filepath.Clean(entry) != entry || entry == ".." || strings.HasPrefix(entry, ".."+string(filepath.Separator)) {
		return "", fmt.Errorf("validate selected path %q: outside project %s or malformed", entry, root)
	}
	absolute := filepath.Join(root, filepath.FromSlash(entry))
	relative, err := filepath.Rel(root, absolute)
	if err != nil || filepath.ToSlash(relative) != filepath.ToSlash(entry) {
		return "", fmt.Errorf("validate selected path %q under %s", entry, root)
	}
	return absolute, nil
}

func readYesNoDecision(reader *bufio.Reader, subject string) (bool, error) {
	line, isPrefix, err := reader.ReadLine()
	if isPrefix {
		return false, fmt.Errorf("read %s decision: answer exceeds 4096 bytes", subject)
	}
	if err != nil && !errors.Is(err, io.EOF) {
		return false, fmt.Errorf("read %s decision: %w", subject, err)
	}
	answer := strings.TrimSpace(string(line))
	switch strings.ToLower(answer) {
	case "", "1", "y", "yes":
		return true, nil
	case "2", "n", "no":
		return false, nil
	default:
		return false, fmt.Errorf("read %s decision: choose 1 for Yes or 2 for No", subject)
	}
}

func pick(process Process, fd, fzf, root string, warnings io.Writer) ([]string, error) {
	fdArgs := []string{"--hidden", "--no-ignore", "--max-depth", "1", "--exclude", ".git", "--print0", ".", root}
	candidates, err := process.Run(fd, fdArgs, nil)
	if err != nil {
		return nil, fmt.Errorf("enumerate paths in %s with fd: %w", root, err)
	}
	if err := writeIgnoredHints(process, root, candidates, warnings); err != nil {
		return nil, err
	}
	selection, err := process.Run(fzf, []string{"--read0", "--print0", "--multi"}, candidates)
	if err != nil {
		var exitErr interface{ ExitCode() int }
		if errors.As(err, &exitErr) && (exitErr.ExitCode() == 1 || exitErr.ExitCode() == 130) {
			return nil, ErrCancelled
		}
		return nil, fmt.Errorf("select paths in %s with fzf: %w", root, err)
	}
	return parseRecords(selection, root)
}

func readGitDecision(reader *bufio.Reader) (bool, error) {
	line, isPrefix, err := reader.ReadLine()
	if isPrefix {
		return false, fmt.Errorf("read Git decision: answer exceeds 4096 bytes")
	}
	if err != nil && !errors.Is(err, io.EOF) {
		return false, fmt.Errorf("read Git decision: %w", err)
	}
	answer := strings.TrimSpace(string(line))
	return strings.EqualFold(answer, "y") || strings.EqualFold(answer, "yes"), nil
}

type gitignoreChoice int

const (
	gitignoreAll gitignoreChoice = iota + 1
	gitignoreCustom
	gitignoreManual
)

func readGitignoreDecision(reader *bufio.Reader) (gitignoreChoice, error) {
	line, isPrefix, err := reader.ReadLine()
	if isPrefix {
		return 0, fmt.Errorf("read .gitignore decision: answer exceeds 4096 bytes")
	}
	if err != nil && !errors.Is(err, io.EOF) {
		return 0, fmt.Errorf("read .gitignore decision: %w", err)
	}
	switch strings.ToLower(strings.TrimSpace(string(line))) {
	case "1", "y", "yes", "all":
		return gitignoreAll, nil
	case "2", "c", "custom":
		return gitignoreCustom, nil
	case "", "3", "m", "manual":
		return gitignoreManual, nil
	default:
		return 0, fmt.Errorf("read .gitignore decision: choose 1 for Yes, 2 for Custom, or 3 for Manual")
	}
}

func listIgnoredPaths(process Process, fd, root string) ([]string, error) {
	git, err := process.LookPath("git")
	if err != nil {
		return nil, fmt.Errorf("find git executable for .gitignore: %w", err)
	}
	fdArgs := []string{"--hidden", "--no-ignore", "--exclude", ".git", "--exclude", policyName, "--print0", ".", root}
	candidates, err := process.Run(fd, fdArgs, nil)
	if err != nil {
		return nil, fmt.Errorf("enumerate .gitignore candidates in %s with fd: %w", root, err)
	}
	ignored, err := process.Run(git, []string{"-C", root, "check-ignore", "--no-index", "--stdin", "-z"}, candidates)
	if err != nil {
		var exitErr interface{ ExitCode() int }
		if errors.As(err, &exitErr) && exitErr.ExitCode() == 1 {
			return nil, nil
		}
		return nil, fmt.Errorf("resolve paths matched by %s: %w", filepath.Join(root, ".gitignore"), err)
	}
	return parseProjectRecords(ignored, root)
}

func pickProjectPaths(process Process, fzf, root string, paths []string) ([]string, error) {
	if len(paths) == 0 {
		return nil, nil
	}
	var candidates bytes.Buffer
	for _, path := range paths {
		candidates.WriteString(path)
		candidates.WriteByte(0)
	}
	selection, err := process.Run(fzf, []string{"--read0", "--print0", "--multi", "--bind", "space:toggle"}, candidates.Bytes())
	if err != nil {
		var exitErr interface{ ExitCode() int }
		if errors.As(err, &exitErr) && (exitErr.ExitCode() == 1 || exitErr.ExitCode() == 130) {
			return nil, ErrCancelled
		}
		return nil, fmt.Errorf("select paths matched by .gitignore: %w", err)
	}
	return parseProjectRecords(selection, root)
}

func parseProjectRecords(data []byte, root string) ([]string, error) {
	if len(data) == 0 {
		return nil, nil
	}
	if data[len(data)-1] != 0 {
		return nil, fmt.Errorf("path selection is not NUL terminated")
	}
	parts := bytes.Split(data[:len(data)-1], []byte{0})
	paths := make([]string, 0, len(parts))
	for _, part := range parts {
		record := string(part)
		if strings.HasSuffix(record, string(filepath.Separator)) {
			record = strings.TrimSuffix(record, string(filepath.Separator))
		}
		if record == "" || filepath.Clean(record) != record {
			return nil, fmt.Errorf("selected path %q is outside the project or malformed", part)
		}
		var relative string
		if filepath.IsAbs(record) {
			var err error
			relative, err = filepath.Rel(root, record)
			if err != nil {
				return nil, fmt.Errorf("normalize selected path %q: %w", part, err)
			}
		} else {
			relative = strings.TrimPrefix(record, "."+string(filepath.Separator))
		}
		if relative == "" || relative == "." || relative == ".." || filepath.Clean(relative) != relative || strings.HasPrefix(relative, ".."+string(filepath.Separator)) || strings.Contains(relative, `\`) {
			return nil, fmt.Errorf("selected path %q is outside the project or malformed", part)
		}
		paths = append(paths, filepath.ToSlash(relative))
	}
	return uniqueSorted(paths), nil
}

func writeIgnoredHints(process Process, root string, candidates []byte, warnings io.Writer) error {
	if _, err := os.Lstat(filepath.Join(root, ".git")); errors.Is(err, os.ErrNotExist) {
		return nil
	} else if err != nil {
		return fmt.Errorf("inspect Git metadata in %s: %w", root, err)
	}
	git, err := process.LookPath("git")
	if err != nil {
		return nil
	}
	ignored, err := process.Run(git, []string{"-C", root, "check-ignore", "--stdin", "-z"}, candidates)
	if err != nil {
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) && exitErr.ExitCode() == 1 {
			return nil
		}
		return fmt.Errorf("inspect Git-ignored paths in %s: %w", root, err)
	}
	entries, err := parseRecords(ignored, root)
	if err != nil {
		return fmt.Errorf("inspect Git-ignored paths: %w", err)
	}
	for _, entry := range entries {
		if _, err := fmt.Fprintf(warnings, "blind: hint: %s is Git-ignored; ignore status is not imported as policy\n", entry); err != nil {
			return fmt.Errorf("write Git-ignored hint: %w", err)
		}
	}
	return nil
}

func parseRecords(data []byte, root string) ([]string, error) {
	if len(data) == 0 {
		return nil, nil
	}
	if data[len(data)-1] != 0 {
		return nil, fmt.Errorf("select paths in %s: fzf output is not NUL terminated", root)
	}
	parts := bytes.Split(data[:len(data)-1], []byte{0})
	entries := make([]string, 0, len(parts))
	for _, part := range parts {
		entry, err := normalizePickerRecord(string(part), root)
		if err != nil {
			return nil, fmt.Errorf("select paths in %s: invalid entry %q", root, part)
		}
		entries = append(entries, filepath.ToSlash(entry))
	}
	return entries, nil
}

func normalizePickerRecord(record, root string) (string, error) {
	directoryMarker := string(filepath.Separator)
	if strings.HasSuffix(record, directoryMarker) {
		record = strings.TrimSuffix(record, directoryMarker)
		if record == "" || strings.HasSuffix(record, directoryMarker) {
			return "", fmt.Errorf("path has an invalid directory marker")
		}
	}

	if filepath.IsAbs(record) {
		if filepath.Clean(record) != record || filepath.Dir(record) != root {
			return "", fmt.Errorf("absolute path is not a clean immediate child")
		}
		entry := filepath.Base(record)
		if entry == "." || entry == string(filepath.Separator) {
			return "", fmt.Errorf("absolute path names the picker root")
		}
		return entry, nil
	}

	entry := strings.TrimPrefix(record, "./")
	if entry == "" || entry == "." || entry == ".." || filepath.Clean(entry) != entry || strings.ContainsAny(entry, `/\\`) {
		return "", fmt.Errorf("relative path is not a clean immediate child")
	}
	return entry, nil
}

func immediateChild(root, entry string) (string, error) {
	joined := filepath.Join(root, entry)
	relative, err := filepath.Rel(root, joined)
	if err != nil {
		return "", fmt.Errorf("validate selected path %q under %s: %w", entry, root, err)
	}
	if relative != entry || relative == "." || relative == ".." || strings.HasPrefix(relative, ".."+string(filepath.Separator)) || strings.Contains(relative, string(filepath.Separator)) {
		return "", fmt.Errorf("validate selected path %q: not an immediate child of %s", entry, root)
	}
	return joined, nil
}

func uniqueSorted(rules []string) []string {
	unique := make(map[string]struct{}, len(rules))
	for _, rule := range rules {
		unique[rule] = struct{}{}
	}
	result := make([]string, 0, len(unique))
	for rule := range unique {
		result = append(result, rule)
	}
	sort.Strings(result)
	return result
}

func createPolicy(destination string, rules []string) (returnErr error) {
	return createPolicyWithPublisher(destination, rules, os.Link)
}

func createPolicyWithPublisher(destination string, rules []string, publish func(string, string) error) (returnErr error) {
	configuredRules := make([]policy.PathRule, len(rules))
	for index, path := range rules {
		configuredRules[index] = policy.PathRule{Path: path, Access: policy.AccessDeny}
	}
	return createPolicyRules(destination, configuredRules, publish)
}

func createPolicyRules(destination string, rules []policy.PathRule, publish func(string, string) error) (returnErr error) {
	settings := policy.Settings{Network: policy.NetworkShared, GitHistory: policy.GitHistoryVisible}
	return createConfiguredPolicy(destination, settings, rules, publish)
}

func createConfiguredPolicy(destination string, settings policy.Settings, rules []policy.PathRule, publish func(string, string) error) (returnErr error) {
	temporary, err := os.CreateTemp(filepath.Dir(destination), ".blindfold.toml.tmp-*")
	if err != nil {
		return fmt.Errorf("create temporary policy beside %s: %w", destination, err)
	}
	temporaryName := temporary.Name()
	isOpen := true
	defer func() {
		if isOpen {
			if err := temporary.Close(); err != nil {
				returnErr = errors.Join(returnErr, fmt.Errorf("close temporary policy %s: %w", temporaryName, err))
			}
		}
		if err := os.Remove(temporaryName); err != nil && !errors.Is(err, os.ErrNotExist) {
			returnErr = errors.Join(returnErr, fmt.Errorf("remove temporary policy %s: %w", temporaryName, err))
		}
	}()
	if err := temporary.Chmod(0o644); err != nil {
		return fmt.Errorf("set temporary policy mode: %w", err)
	}
	if _, err := fmt.Fprintln(temporary, "version = 1"); err != nil {
		return fmt.Errorf("write temporary policy: %w", err)
	}
	if _, err := fmt.Fprintf(temporary, "\n[settings]\nnetwork = %q\ngit_history = %q\n", settings.Network, settings.GitHistory); err != nil {
		return fmt.Errorf("write temporary policy settings: %w", err)
	}
	for _, rule := range rules {
		encoded, err := tomlString(rule.Path)
		if err != nil {
			return fmt.Errorf("encode policy path %q: %w", rule.Path, err)
		}
		if _, err := fmt.Fprintf(temporary, "\n[[paths]]\npath = %s\naccess = %q\n", encoded, rule.Access); err != nil {
			return fmt.Errorf("write temporary policy: %w", err)
		}
	}
	if err := temporary.Sync(); err != nil {
		return fmt.Errorf("sync temporary policy: %w", err)
	}
	closeErr := temporary.Close()
	isOpen = false
	if closeErr != nil {
		return fmt.Errorf("close temporary policy: %w", closeErr)
	}
	if err := publish(temporaryName, destination); err != nil {
		if errors.Is(err, os.ErrExist) {
			return fmt.Errorf("create policy %s: file already exists", destination)
		}
		return fmt.Errorf("publish policy %s: %w", destination, err)
	}
	return nil
}

func tomlString(value string) (string, error) {
	if !utf8.ValidString(value) {
		return "", fmt.Errorf("filename is not valid UTF-8")
	}
	var encoded strings.Builder
	encoded.WriteByte('"')
	for _, character := range value {
		switch character {
		case '"':
			encoded.WriteString(`\"`)
		case '\\':
			encoded.WriteString(`\\`)
		case '\b':
			encoded.WriteString(`\b`)
		case '\t':
			encoded.WriteString(`\t`)
		case '\n':
			encoded.WriteString(`\n`)
		case '\f':
			encoded.WriteString(`\f`)
		case '\r':
			encoded.WriteString(`\r`)
		default:
			if character < 0x20 || character == 0x7f {
				const hexadecimal = "0123456789ABCDEF"
				encoded.WriteString(`\u00`)
				encoded.WriteByte(hexadecimal[byte(character)>>4])
				encoded.WriteByte(hexadecimal[byte(character)&0x0f])
			} else {
				encoded.WriteRune(character)
			}
		}
	}
	encoded.WriteByte('"')
	return encoded.String(), nil
}
