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
