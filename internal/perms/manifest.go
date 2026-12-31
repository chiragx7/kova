package perms

import (
	"fmt"
	"strconv"
	"strings"
)

// PermSpec represents a normalized, validated permission specification.
type PermSpec struct {
	Kind     string // "console", "clock", "ffi", "env", "net", "fs.read", "fs.write"
	Scope    string // host, path, or env key (empty when Wildcard or unscoped)
	Wildcard bool   // true for (*)
}

func (p PermSpec) String() string {
	if !RequiresScope(p.Kind) {
		return p.Kind
	}
	if p.Wildcard {
		return fmt.Sprintf("%s(*)", p.Kind)
	}
	return fmt.Sprintf("%s(%q)", p.Kind, p.Scope)
}

// KnownPermission returns true if kind is a valid Kova permission category.
func KnownPermission(kind string) bool {
	switch kind {
	case "console", "clock", "ffi", "env", "net", "fs.read", "fs.write":
		return true
	default:
		return false
	}
}

// RequiresScope returns true if this permission kind requires a scope argument like ("...") or (*).
func RequiresScope(kind string) bool {
	switch kind {
	case "env", "net", "fs.read", "fs.write":
		return true
	default:
		return false
	}
}

// Manifest represents a parsed `kova.toml` package security manifest.
type Manifest struct {
	PackageName     string
	Permissions     []PermSpec
	HasCeiling      bool                  // true when permissions = [...] was explicitly declared
	DepCeilings     map[string][]PermSpec // host-enforced max permissions per dependency under [dependencies]
	HasDependencies bool                  // true if [dependencies] section was present
}

const maxManifestBytes = 64 * 1024

// ParseManifest parses a minimal, strict `kova.toml` manifest.
// Example:
//
//	name = "billing_app"
//	permissions = ["console", "env(STRIPE_KEY)", "net(api.stripe.com)"]
//
//	[dependencies]
//	fast_json = []
//	stripe_sdk = ["net(api.stripe.com)"]
func ParseManifest(src string) (*Manifest, error) {
	if len(src) > maxManifestBytes {
		return nil, fmt.Errorf("kova.toml: manifest exceeds maximum allowed size (%d bytes)", maxManifestBytes)
	}
	m := &Manifest{
		DepCeilings: make(map[string][]PermSpec),
	}
	seenTop := make(map[string]bool)
	seenDeps := make(map[string]bool)
	section := ""
	lines := strings.Split(strings.ReplaceAll(src, "\r\n", "\n"), "\n")
	for lineNo, raw := range lines {
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if strings.HasPrefix(line, "[") {
			hdr := stripInlineComment(line)
			if !strings.HasSuffix(hdr, "]") {
				return nil, fmt.Errorf("kova.toml:%d: malformed section header %q", lineNo+1, line)
			}
			secName := strings.TrimSpace(hdr[1 : len(hdr)-1])
			if secName != "dependencies" {
				return nil, fmt.Errorf("kova.toml:%d: unknown manifest section [%s] (only [dependencies] is allowed)", lineNo+1, secName)
			}
			if m.HasDependencies {
				return nil, fmt.Errorf("kova.toml:%d: duplicate [dependencies] section", lineNo+1)
			}
			section = secName
			m.HasDependencies = true
			continue
		}
		eq := strings.IndexByte(line, '=')
		if eq < 0 {
			return nil, fmt.Errorf("kova.toml:%d: expected `key = value`", lineNo+1)
		}
		key := strings.TrimSpace(line[:eq])
		if key == "" {
			return nil, fmt.Errorf("kova.toml:%d: empty key before `=`", lineNo+1)
		}
		val := stripInlineComment(strings.TrimSpace(line[eq+1:]))

		if section == "dependencies" {
			if seenDeps[key] {
				return nil, fmt.Errorf("kova.toml:%d: duplicate dependency entry %q", lineNo+1, key)
			}
			seenDeps[key] = true
			specs, err := parsePermList(val, lineNo+1)
			if err != nil {
				return nil, err
			}
			m.DepCeilings[key] = specs
			continue
		}

		if seenTop[key] {
			return nil, fmt.Errorf("kova.toml:%d: duplicate manifest key %q", lineNo+1, key)
		}
		seenTop[key] = true

		switch key {
		case "name":
			s, err := unquote(val)
			if err != nil {
				return nil, fmt.Errorf("kova.toml:%d: invalid package name: %w", lineNo+1, err)
			}
			m.PackageName = s
		case "permissions":
			m.HasCeiling = true
			specs, err := parsePermList(val, lineNo+1)
			if err != nil {
				return nil, err
			}
			m.Permissions = specs
		case "version":
			// Optional metadata field
			if _, err := unquote(val); err != nil {
				return nil, fmt.Errorf("kova.toml:%d: invalid version: %w", lineNo+1, err)
			}
		default:
			return nil, fmt.Errorf("kova.toml:%d: unknown manifest key %q (check spelling — security manifests reject unknown keys)", lineNo+1, key)
		}
	}
	return m, nil
}

func splitQuotedCommaList(s string) ([]string, error) {
	var items []string
	var cur strings.Builder
	inQuote := false
	escaped := false
	for i := 0; i < len(s); i++ {
		c := s[i]
		if escaped {
			cur.WriteByte(c)
			escaped = false
			continue
		}
		if c == '\\' && inQuote {
			cur.WriteByte(c)
			escaped = true
			continue
		}
		if c == '"' {
			inQuote = !inQuote
			cur.WriteByte(c)
		} else if c == ',' && !inQuote {
			items = append(items, cur.String())
			cur.Reset()
		} else {
			cur.WriteByte(c)
		}
	}
	if inQuote {
		return nil, fmt.Errorf("unterminated quoted string in permission list")
	}
	items = append(items, cur.String())
	return items, nil
}

func parsePermList(val string, lineNo int) ([]PermSpec, error) {
	if !strings.HasPrefix(val, "[") || !strings.HasSuffix(val, "]") {
		return nil, fmt.Errorf("kova.toml:%d: permissions must be a [...] list", lineNo)
	}
	inner := strings.TrimSpace(val[1 : len(val)-1])
	if inner == "" {
		return nil, nil
	}
	items, err := splitQuotedCommaList(inner)
	if err != nil {
		return nil, fmt.Errorf("kova.toml:%d: %w", lineNo, err)
	}
	var specs []PermSpec
	for idx, item := range items {
		item = strings.TrimSpace(item)
		if item == "" {
			// Allow a single trailing comma (standard TOML), but reject empty middle items like ["a", , "b"]
			if idx == len(items)-1 {
				continue
			}
			return nil, fmt.Errorf("kova.toml:%d: empty entry in permission list", lineNo)
		}
		s, err := unquote(item)
		if err != nil {
			return nil, fmt.Errorf("kova.toml:%d: invalid permission entry %q: %w", lineNo, item, err)
		}
		spec, err := ParsePermString(s)
		if err != nil {
			return nil, fmt.Errorf("kova.toml:%d: %w", lineNo, err)
		}
		specs = append(specs, spec)
	}
	return specs, nil
}

// ParsePermString parses strings like `console`, `net(api.stripe.com)`, `env(*)`, `fs.read(./data)`.
func ParsePermString(s string) (PermSpec, error) {
	s = strings.TrimSpace(s)
	lp := strings.IndexByte(s, '(')
	if lp < 0 {
		if !KnownPermission(s) {
			return PermSpec{}, fmt.Errorf("unknown permission %q", s)
		}
		if RequiresScope(s) {
			return PermSpec{}, fmt.Errorf("permission %q requires a scope, e.g. %s(...)", s, s)
		}
		return PermSpec{Kind: s}, nil
	}
	if !strings.HasSuffix(s, ")") {
		return PermSpec{}, fmt.Errorf("malformed permission %q: missing closing ')'", s)
	}
	kind := strings.TrimSpace(s[:lp])
	scope := strings.TrimSpace(s[lp+1 : len(s)-1])
	// Allow optional quotes inside scope e.g. net("api.stripe.com")
	if len(scope) >= 2 && scope[0] == '"' && scope[len(scope)-1] == '"' {
		scope = scope[1 : len(scope)-1]
	}
	if !KnownPermission(kind) {
		return PermSpec{}, fmt.Errorf("unknown permission %q", kind)
	}
	if !RequiresScope(kind) {
		return PermSpec{}, fmt.Errorf("permission %q does not accept a scope", kind)
	}
	if scope == "*" {
		return PermSpec{Kind: kind, Wildcard: true}, nil
	}
	if scope == "" {
		return PermSpec{}, fmt.Errorf("permission %q cannot have an empty scope", kind)
	}
	return PermSpec{Kind: kind, Scope: scope}, nil
}

func stripInlineComment(s string) string {
	inQuote := false
	escaped := false
	for i := 0; i < len(s); i++ {
		if escaped {
			escaped = false
			continue
		}
		if s[i] == '\\' && inQuote {
			escaped = true
			continue
		}
		if s[i] == '"' {
			inQuote = !inQuote
		} else if s[i] == '#' && !inQuote {
			return strings.TrimSpace(s[:i])
		}
	}
	return s
}

func unquote(s string) (string, error) {
	s = strings.TrimSpace(s)
	if len(s) < 2 || s[0] != '"' || s[len(s)-1] != '"' {
		return "", fmt.Errorf("expected double-quoted string, got %q", s)
	}
	out, err := strconv.Unquote(s)
	if err != nil {
		return "", fmt.Errorf("invalid quoted string %q: %w", s, err)
	}
	return out, nil
}
