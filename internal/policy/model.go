package policy

const CurrentVersion = 1

type Access string

const (
	AccessDeny      Access = "deny"
	AccessReadOnly  Access = "read-only"
	AccessReadWrite Access = "read-write"
)

type Policy struct {
	Version int
	Paths   []PathRule
}

type PathRule struct {
	Path     string
	Access   Access
	Optional bool
	Reason   string
}

type ResolvedPathRule struct {
	Rule          PathRule
	AbsolutePath  string
	CanonicalPath string
}

type TargetKind string

const (
	TargetKindFile      TargetKind = "file"
	TargetKindDirectory TargetKind = "directory"
)

type RuleOrigin string

const (
	RuleOriginExplicit  RuleOrigin = "explicit"
	RuleOriginImplicit  RuleOrigin = "implicit"
	RuleOriginCoalesced RuleOrigin = "coalesced"
	RuleOriginPolicy    RuleOrigin = "policy"
)

type EffectiveRule struct {
	Rule          PathRule
	AbsolutePath  string
	CanonicalPath string
	TargetKind    TargetKind
	RuleOrigin    RuleOrigin
}

type EffectivePolicy struct {
	Rules    []EffectiveRule
	Warnings []string
}
