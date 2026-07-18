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

	"golang.org/x/term"
)

type treeEntry struct {
	name  string
	isDir bool
}

func isTerminal(file *os.File) bool {
	return term.IsTerminal(int(file.Fd()))
}

func browseProjectTree(reader *bufio.Reader, input *os.File, output io.Writer, root string) (paths []string, returnErr error) {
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

func browseTree(reader *bufio.Reader, output io.Writer, root string) ([]string, error) {
	current := root
	cursor := 0
	selected := make(map[string]struct{})
	for {
		entries, err := readTreeEntries(current)
		if err != nil {
			return nil, err
		}
		if cursor >= len(entries) {
			cursor = max(0, len(entries)-1)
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
				cursor--
			}
		case "down":
			if cursor+1 < len(entries) {
				cursor++
			}
		case "left":
			if current != root {
				current = filepath.Dir(current)
				cursor = 0
			}
		case "right":
			if len(entries) > 0 && entries[cursor].isDir {
				current = filepath.Join(current, entries[cursor].name)
				cursor = 0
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
				selected[relative] = struct{}{}
			}
		case "enter":
			paths := make([]string, 0, len(selected))
			for path := range selected {
				paths = append(paths, path)
			}
			sort.Strings(paths)
			if _, err := fmt.Fprint(output, "\x1b[2J\x1b[H"); err != nil {
				return nil, fmt.Errorf("clear path browser: %w", err)
			}
			return paths, nil
		case "cancel":
			return nil, ErrCancelled
		}
	}
}

func readTreeEntries(directory string) ([]treeEntry, error) {
	directoryEntries, err := os.ReadDir(directory)
	if err != nil {
		return nil, fmt.Errorf("list project directory %s: %w", directory, err)
	}
	entries := make([]treeEntry, 0, len(directoryEntries))
	for _, entry := range directoryEntries {
		if entry.Name() == ".git" || entry.Name() == policyName {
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

func renderTree(output io.Writer, root, current string, entries []treeEntry, cursor int, selected map[string]struct{}) error {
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
	screen.WriteString("\x1b[2J\x1b[HStep 3/3: Select protected files and directories\r\n")
	screen.WriteString("Up/Down move  Left/Right leave/enter directory  Space toggle  Enter submit  Ctrl-C cancel\r\n\r\n")
	fmt.Fprintf(&screen, "Project %s\r\n", relativeDirectory)
	if len(entries) == 0 {
		screen.WriteString("  (empty directory)\r\n")
	}
	for index, entry := range entries {
		relative, relErr := filepath.Rel(root, filepath.Join(current, entry.name))
		if relErr != nil {
			return fmt.Errorf("render project entry: %w", relErr)
		}
		checkbox := "[ ]"
		if _, ok := selected[filepath.ToSlash(relative)]; ok {
			checkbox = "[x]"
		}
		pointer := " "
		if index == cursor {
			pointer = ">"
		}
		suffix := ""
		if entry.isDir {
			suffix = "/"
		}
		fmt.Fprintf(&screen, "%s %s %s%s\r\n", pointer, checkbox, entry.name, suffix)
	}
	if _, err := io.WriteString(output, screen.String()); err != nil {
		return fmt.Errorf("render path browser: %w", err)
	}
	return nil
}

func readTreeKey(reader *bufio.Reader) (string, error) {
	key, err := reader.ReadByte()
	if err != nil {
		return "", err
	}
	switch key {
	case 3:
		return "cancel", nil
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
