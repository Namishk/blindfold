package explain

import (
	"bytes"
	"strings"
	"testing"

	"blindfold/internal/policy"
	"blindfold/internal/sandbox"
)

func TestExplainRendersLiteralRuleStatesAndWarnings(t *testing.T) {
	report := Report{
		PolicyPath:  "/work/repo/.blindfold.toml",
		ProjectRoot: "/work/repo",
		Requested: []policy.ResolvedPathRule{
			{Rule: policy.PathRule{Path: ".env", Access: policy.AccessDeny, Reason: "auth-token-sentinel"}, AbsolutePath: "/work/repo/.env", CanonicalPath: "/work/repo/.env"},
			{Rule: policy.PathRule{Path: "$MISSING", Access: policy.AccessDeny, Optional: true}, AbsolutePath: "/outside/not-created"},
		},
		Effective: []policy.EffectiveRule{{CanonicalPath: "/work/repo/.env", TargetKind: policy.TargetKindFile}},
		Controls:  []sandbox.ControlTarget{{Kind: sandbox.ControlKindDBus, RequestedPath: "/run/user/1000/bus", CanonicalPath: "/run/user/1000/bus", Presence: sandbox.ControlPresencePresent}, {Kind: sandbox.ControlKindSSHAgent, Presence: sandbox.ControlPresenceAbsent}},
		Plan: sandbox.Plan{Mounts: []sandbox.MountExplanation{
			{Operation: sandbox.MountBaseHostReadOnly, TargetPath: "/"},
			{Operation: sandbox.MountDenyFile, TargetPath: "/work/repo/.env", RuleOrigin: policy.RuleOriginExplicit, Reason: "auth-token-sentinel"},
			{Operation: sandbox.MountDenyFile, TargetPath: "/run/user/1000/bus", RuleOrigin: policy.RuleOriginImplicit},
			{Operation: sandbox.MountDenyDirectory, TargetPath: "/work/repo/.git", RuleOrigin: policy.RuleOriginCoalesced},
			{Operation: sandbox.MountOperation("unknown"), TargetPath: "/invalid"},
		}},
	}
	var output bytes.Buffer
	if err := Render(&output, report); err != nil {
		t.Fatal(err)
	}
	const want = `Policy: /work/repo/.blindfold.toml
Project: /work/repo
Rules:
  enforced requested=.env absolute=/work/repo/.env canonical=/work/repo/.env access=deny type=file optional=false
  optional-missing requested=$MISSING absolute=/outside/not-created canonical=- access=deny type=missing optional=true
Host controls:
  dbus path=/run/user/1000/bus presence=present
  ssh-agent path=- presence=absent
Mounts:
  enforced operation=base-host-read-only target=/ origin=system
  enforced operation=deny-file target=/work/repo/.env origin=explicit
  implicit operation=deny-file target=/run/user/1000/bus origin=implicit
  coalesced operation=deny-directory target=/work/repo/.git origin=coalesced
  invalid operation=unknown target=/invalid origin=system
Network: retained (host network namespace is shared).
Git: warning: Git metadata is denied; repository Git operations are unavailable. External alternates and GIT_DIR are not discovered.
Limitations: filesystem paths created after startup are not dynamically protected; environment values, kernel attacks, remote services, and hard-link aliases to files beneath denied directories are outside the guarantee.
`
	if output.String() != want {
		t.Fatalf("output mismatch\n got: %q\nwant: %q", output.String(), want)
	}
	if strings.Contains(output.String(), "auth-token-sentinel") {
		t.Fatalf("explanation leaked auth-like reason: %q", output.String())
	}
}

func TestExplainRendersRequestedRuleFromExactEffectiveState(t *testing.T) {
	report := Report{
		PolicyPath:  "/p/.blindfold.toml",
		ProjectRoot: "/p",
		Requested: []policy.ResolvedPathRule{
			{Rule: policy.PathRule{Path: "coalesced", Access: policy.AccessDeny}, AbsolutePath: "/p/coalesced", CanonicalPath: "/p/coalesced"},
			{Rule: policy.PathRule{Path: "invalid", Access: policy.AccessReadOnly}, AbsolutePath: "/p/invalid", CanonicalPath: "/p/invalid"},
		},
		Effective: []policy.EffectiveRule{{CanonicalPath: "/p/coalesced", TargetKind: policy.TargetKindDirectory, RuleOrigin: policy.RuleOriginCoalesced}},
	}
	var output bytes.Buffer
	if err := Render(&output, report); err != nil {
		t.Fatal(err)
	}
	const want = `Policy: /p/.blindfold.toml
Project: /p
Rules:
  coalesced requested=coalesced absolute=/p/coalesced canonical=/p/coalesced access=deny type=directory optional=false
  invalid requested=invalid absolute=/p/invalid canonical=/p/invalid access=read-only type=invalid optional=false
Host controls:
Mounts:
Network: retained (host network namespace is shared).
Git: Git metadata is inside the project or absent; ordinary Git remains available.
Limitations: filesystem paths created after startup are not dynamically protected; environment values, kernel attacks, remote services, and hard-link aliases to files beneath denied directories are outside the guarantee.
`
	if output.String() != want {
		t.Fatalf("output mismatch\n got: %q\nwant: %q", output.String(), want)
	}
}

func TestExplainReportsIsolatedNetwork(t *testing.T) {
	report := Report{PolicyPath: "/p/.blindfold.toml", ProjectRoot: "/p", Plan: sandbox.Plan{Network: sandbox.NetworkIsolated}}
	var output bytes.Buffer
	if err := Render(&output, report); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(output.String(), "Network: isolated (a private network namespace is used).") {
		t.Fatalf("output = %q", output.String())
	}
}

func TestDryRunShellEscapesArgumentsWithoutChangingPlan(t *testing.T) {
	plan := sandbox.Plan{Executable: "/usr/bin/bwrap", Args: []string{"--perms", "000", "--ro-bind-data", "3", "/p/secret", "--", "/usr/bin/codex", "two words", "$HOME", "it's"}, Mounts: []sandbox.MountExplanation{{Operation: sandbox.MountDenyFile, TargetPath: "/p/secret", RuleOrigin: policy.RuleOriginExplicit}}}
	report := Report{PolicyPath: "/p/.blindfold.toml", ProjectRoot: "/p", Plan: plan}
	var output bytes.Buffer
	if err := RenderDryRun(&output, report); err != nil {
		t.Fatal(err)
	}
	const want = `Policy: /p/.blindfold.toml
Project: /p
Rules:
Host controls:
Mounts:
  enforced operation=deny-file target=/p/secret origin=explicit
Network: retained (host network namespace is shared).
Git: Git metadata is inside the project or absent; ordinary Git remains available.
Limitations: filesystem paths created after startup are not dynamically protected; environment values, kernel attacks, remote services, and hard-link aliases to files beneath denied directories are outside the guarantee.
Command:
  /usr/bin/bwrap --perms 000 --ro-bind-data 3 /p/secret -- /usr/bin/codex '<redacted-agent-argument>' '<redacted-agent-argument>' '<redacted-agent-argument>'
`
	if output.String() != want {
		t.Fatalf("dry-run mismatch\n got: %q\nwant: %q", output.String(), want)
	}
	if plan.Args[8] != "$HOME" || plan.Args[9] != "it's" {
		t.Fatalf("renderer mutated argv: %#v", plan.Args)
	}
}

func TestDryRunDoesNotLeakAuthOrEnvironmentArgumentValues(t *testing.T) {
	const auth = "auth-token-sentinel"
	const environment = "environment-secret-sentinel"
	report := Report{PolicyPath: "/p/.blindfold.toml", ProjectRoot: "/p", Plan: sandbox.Plan{Executable: "/usr/bin/bwrap", Args: []string{"--ro-bind", "/path/from/environment", "/path/from/environment", "--", "/usr/bin/codex", "--dangerously-bypass-approvals-and-sandbox", auth, environment}}}
	var output bytes.Buffer
	if err := RenderDryRun(&output, report); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(output.String(), auth) || strings.Contains(output.String(), environment) {
		t.Fatalf("dry-run leaked argument values: %q", output.String())
	}
	if !strings.Contains(output.String(), "/path/from/environment") {
		t.Fatalf("dry-run omitted path-valued plan data: %q", output.String())
	}
}
