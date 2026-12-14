package approval

import (
	"errors"
	"fmt"
	"path"
	"strings"
)

// A shell pattern, as path.Match reads it, in which ** also matches across
// slashes. So one pattern can cover a whole tree of paths (ADR 0014). Trust
// rules use globs, not regular expressions (ADR 0005). The zero Glob is unset.
type Glob struct {
	pattern string
}

const doubleStar = "**"

var errEmptyGlob = errors.New("empty glob; omit the key to match anything")

// Errors when s is empty, or when a part of it between **s is not a pattern
// that path.Match accepts.
func ParseGlob(s string) (Glob, error) {
	if s == "" {
		return Glob{}, errEmptyGlob
	}
	for part := range strings.SplitSeq(s, doubleStar) {
		if _, err := path.Match(part, ""); err != nil {
			return Glob{}, fmt.Errorf("invalid glob %q: %w", s, err)
		}
	}
	return Glob{pattern: s}, nil
}

// Returns the glob for a pattern written in code. Panics when ParseGlob
// rejects it.
func MustGlob(s string) Glob {
	g, err := ParseGlob(s)
	if err != nil {
		panic(err)
	}
	return g
}

// Returns the globs for patterns written in code. Panics as MustGlob does.
func MustGlobs(patterns ...string) Globs {
	gs := make(Globs, len(patterns))
	for i, p := range patterns {
		gs[i] = MustGlob(p)
	}
	return gs
}

// Checks whether g is unset. The omitempty and omitzero tags use it to leave an
// unset glob out of YAML and JSON.
func (g Glob) IsZero() bool {
	return g.pattern == ""
}

func (g Glob) String() string {
	return g.pattern
}

func (g Glob) MarshalText() ([]byte, error) {
	return []byte(g.pattern), nil
}

// Errors as ParseGlob does.
func (g *Glob) UnmarshalText(text []byte) error {
	parsed, err := ParseGlob(string(text))
	if err != nil {
		return err
	}
	*g = parsed
	return nil
}

// Checks whether the pattern matches all of s. The zero Glob matches only the
// empty string.
func (g Glob) Matches(s string) bool {
	return matchPattern(g.pattern, s)
}

// Checks whether g is unset or matches s.
func (g Glob) Admits(s string) bool {
	return g.IsZero() || g.Matches(s)
}

func matchPattern(pattern, s string) bool {
	head, rest, found := strings.Cut(pattern, doubleStar)
	if !found {
		// ParseGlob checked every part, so path.Match cannot error here.
		ok, _ := path.Match(pattern, s)
		return ok
	}
	// ponytail: tries every split around each **, so the cost grows by a power
	// of len(s) per **. Memoize on (pattern, offset) if patterns grow.
	for i := 0; i <= len(s); i++ {
		if ok, _ := path.Match(head, s[:i]); !ok {
			continue
		}
		for j := i; j <= len(s); j++ {
			if matchPattern(rest, s[j:]) {
				return true
			}
		}
	}
	return false
}
