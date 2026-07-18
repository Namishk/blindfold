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
	rules    []EffectiveRule
	warnings []string
}

func (p EffectivePolicy) Rules() []EffectiveRule {
	return append([]EffectiveRule(nil), p.rules...)
}

func (p EffectivePolicy) Warnings() []string {
	return append([]string(nil), p.warnings...)
}
