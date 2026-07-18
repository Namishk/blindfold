package sandbox

import (
	"path/filepath"
	"reflect"
	"testing"
)

func TestAgentArgsKeepDirectoriesInsideProject(t *testing.T) {
	fixture := newCodexFixture(t)
	tests := []struct {
		name     string
		validate func([]string, string, string) ([]string, error)
		inside   []string
		outside  []string
	}{
		{name: "claude", validate: ValidateClaudeArgs, inside: []string{"--add-dir", "child"}, outside: []string{"--add-dir", fixture.outside}},
		{name: "opencode dir", validate: ValidateOpenCodeArgs, inside: []string{"run", "--dir", "child", "hello"}, outside: []string{"run", "--dir", fixture.outside}},
		{name: "opencode cwd", validate: ValidateOpenCodeArgs, inside: []string{"acp", "--cwd=child"}, outside: []string{"acp", "--cwd=" + filepath.ToSlash(fixture.outside)}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			got, err := test.validate(test.inside, fixture.project, fixture.project)
			if err != nil || !reflect.DeepEqual(got, test.inside) {
				t.Fatalf("inside args = %#v, error = %v", got, err)
			}
			if got, err := test.validate(test.outside, fixture.project, fixture.project); err == nil || got != nil {
				t.Fatalf("outside args = %#v, error = %v", got, err)
			}
		})
	}
}
