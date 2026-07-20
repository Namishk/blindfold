package initui

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"blindfold/internal/policy"

	"golang.org/x/term"
)

type treeEntry struct {
	name  string
	isDir bool
}

type selectedPath struct {
	path   string
	access policy.Access
}

func isTerminal(file *os.File) bool {
	return term.IsTerminal(int(file.Fd()))
}

func browseProjectTree(reader *bufio.Reader, input *os.File, output io.Writer, root string) (paths []selectedPath, returnErr error) {
	state, err := term.MakeRaw(int(input.Fd()))
	if err != nil {
		return nil, fmt.Errorf("start interactive path browser: %w", err)
	}
	defer func() {
		if err := term.Restore(int(input.Fd()), state); err != nil {
			returnErr = errors.Join(returnErr, fmt.Errorf("restore terminal after path browser: %w", err))
		}
	}()
	return browseTree(reader, output, root)
}

func browseTree(reader *bufio.Reader, output io.Writer, root string) ([]selectedPath, error) {
	current := root
	cursors := map[string]int{root: 0}
	selected := make(map[string]policy.Access)
	for {
		cursor := cursors[current]
		entries, err := readTreeEntries(current)
		if err != nil {
			return nil, err
		}
		if cursor >= len(entries) {
			cursor = max(0, len(entries)-1)
			cursors[current] = cursor
		}
		if err := renderTree(output, root, current, entries, cursor, selected); err != nil {
			return nil, err
		}
		key, err := readTreeKey(reader)
		if errors.Is(err, io.EOF) {
			return nil, ErrCancelled
		}
		if err != nil {
			return nil, fmt.Errorf("read path browser input: %w", err)
		}
		switch key {
		case "up":
			if cursor > 0 {
				cursors[current]--
			}
		case "down":
			if cursor+1 < len(entries) {
				cursors[current]++
			}
		case "parent":
			if current != root {
				current = filepath.Dir(current)
			}
		case "left":
			if cycleSelectedAccess(entries, cursor, current, root, selected, -1) {
				continue
			}
			if current != root {
				current = filepath.Dir(current)
			}
		case "right":
			if cycleSelectedAccess(entries, cursor, current, root, selected, 1) {
				continue
			}
			if len(entries) > 0 && entries[cursor].isDir {
				current = filepath.Join(current, entries[cursor].name)
			}
		case "space":
			if len(entries) == 0 {
				continue
			}
			relative, err := filepath.Rel(root, filepath.Join(current, entries[cursor].name))
			if err != nil {
				return nil, fmt.Errorf("resolve selected path: %w", err)
			}
			relative = filepath.ToSlash(relative)
			if _, ok := selected[relative]; ok {
				delete(selected, relative)
			} else {
				removeOverlappingSelections(selected, relative)
				selected[relative] = policy.AccessDeny
			}
		case "enter":
			paths := make([]selectedPath, 0, len(selected))
			for path, access := range selected {
				paths = append(paths, selectedPath{path: path, access: access})
			}
			sort.Slice(paths, func(left, right int) bool { return paths[left].path < paths[right].path })
			if _, err := fmt.Fprint(output, "\x1b[2J\x1b[H"); err != nil {
				return nil, fmt.Errorf("clear path browser: %w", err)
			}
			return paths, nil
		case "cancel":
			return nil, ErrCancelled
		}
	}
}

func cycleSelectedAccess(entries []treeEntry, cursor int, current, root string, selected map[string]policy.Access, direction int) bool {
	if len(entries) == 0 {
		return false
	}
	relative, err := filepath.Rel(root, filepath.Join(current, entries[cursor].name))
	if err != nil {
		return false
	}
	relative = filepath.ToSlash(relative)
	access, ok := selected[relative]
	if !ok {
		return false
	}
	levels := []policy.Access{policy.AccessDeny, policy.AccessReadOnly, policy.AccessReadWrite}
	index := 0
	for levelIndex, level := range levels {
		if level == access {
			index = levelIndex
			break
		}
	}
	index = (index + direction + len(levels)) % len(levels)
	selected[relative] = levels[index]
	return true
}

func removeOverlappingSelections(selected map[string]policy.Access, path string) {
	for existing := range selected {
		if isPathAncestor(existing, path) || isPathAncestor(path, existing) {
			delete(selected, existing)
		}
	}
}

func isPathAncestor(ancestor, descendant string) bool {
	relative, err := filepath.Rel(filepath.FromSlash(ancestor), filepath.FromSlash(descendant))
	return err == nil && relative != "." && relative != ".." && !strings.HasPrefix(relative, ".."+string(filepath.Separator))
}

func readTreeEntries(directory string) ([]treeEntry, error) {
	directoryEntries, err := os.ReadDir(directory)
	if err != nil {
		return nil, fmt.Errorf("list project directory %s: %w", directory, err)
	}
	entries := make([]treeEntry, 0, len(directoryEntries))
	for _, entry := range directoryEntries {
		if entry.Name() == policyName || entry.Name() == ".git" {
			continue
		}
		entries = append(entries, treeEntry{name: entry.Name(), isDir: entry.IsDir()})
	}
	sort.SliceStable(entries, func(left, right int) bool {
		if entries[left].isDir != entries[right].isDir {
			return entries[left].isDir
		}
		return entries[left].name < entries[right].name
	})
	return entries, nil
}

func renderTree(output io.Writer, root, current string, entries []treeEntry, cursor int, selected map[string]policy.Access) error {
	relativeDirectory, err := filepath.Rel(root, current)
	if err != nil {
		return fmt.Errorf("render project directory: %w", err)
	}
	if relativeDirectory == "." {
		relativeDirectory = "/"
	} else {
		relativeDirectory = "/" + filepath.ToSlash(relativeDirectory)
	}
	var screen strings.Builder
	screen.WriteString("\x1b[2J\x1b[HStep 3/5: Select protected files and directories\r\n")
	screen.WriteString("Up/Down move  Space toggle  Left/Right change selected access or navigate  Backspace parent  Enter submit  Ctrl-C cancel\r\n\r\n")
	fmt.Fprintf(&screen, "Project %s\r\n", relativeDirectory)
	if len(entries) == 0 {
		screen.WriteString("  (empty directory)\r\n")
	}
	for index, entry := range entries {
		relative, relErr := filepath.Rel(root, filepath.Join(current, entry.name))
		if relErr != nil {
			return fmt.Errorf("render project entry: %w", relErr)
		}
		relative = filepath.ToSlash(relative)
		checkbox := "[ ]"
		access, ok := selected[relative]
		if ok {
			checkbox = "[x]"
		} else if entry.isDir && hasSelectedDescendant(selected, relative) {
			checkbox = "[~]"
		}
		pointer := " "
		if index == cursor {
			pointer = ">"
		}
		suffix := ""
		if entry.isDir {
			suffix = "/"
		}
		accessLabel := ""
		if ok {
			accessLabel = "  <" + string(access) + ">"
		}
		fmt.Fprintf(&screen, "%s %s %s%s%s\r\n", pointer, checkbox, entry.name, suffix, accessLabel)
	}
	if _, err := io.WriteString(output, screen.String()); err != nil {
		return fmt.Errorf("render path browser: %w", err)
	}
	return nil
}

func hasSelectedDescendant(selected map[string]policy.Access, directory string) bool {
	for path := range selected {
		if isPathAncestor(directory, path) {
			return true
		}
	}
	return false
}

func readTreeKey(reader *bufio.Reader) (string, error) {
	key, err := reader.ReadByte()
	if err != nil {
		return "", err
	}
	switch key {
	case 3:
		return "cancel", nil
	case 8, 127:
		return "parent", nil
	case ' ':
		return "space", nil
	case '\r', '\n':
		return "enter", nil
	case 27:
		opening, err := reader.ReadByte()
		if err != nil {
			return "", err
		}
		direction, err := reader.ReadByte()
		if err != nil {
			return "", err
		}
		if opening != '[' {
			return "", nil
		}
		switch direction {
		case 'A':
			return "up", nil
		case 'B':
			return "down", nil
		case 'C':
			return "right", nil
		case 'D':
			return "left", nil
		}
	}
	return "", nil
}
