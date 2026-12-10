// Package strs holds helpers for string types and items keyed by them.
package strs

import (
	"fmt"
	"regexp"
	"slices"
	"strings"
	"unicode/utf8"
)

// Returns s truncated to at most n characters. A truncated s ends in an
// ellipsis, which counts toward n. Panics when n < 1 and s is longer than n.
func Truncate(s string, n int) string {
	if utf8.RuneCountInString(s) <= n {
		return s
	}
	return string([]rune(s)[:n-1]) + "…"
}

// Returns the words of s on one line, one space between each two.
func OneLine(s string) string { return strings.Join(strings.Fields(s), " ") }

// Returns the parts that are not empty, joined by sep. Leaves parts unchanged.
func JoinNonEmpty(sep string, parts ...string) string {
	return strings.Join(slices.DeleteFunc(slices.Clone(parts), func(s string) bool { return s == "" }), sep)
}

// Returns values as plain strings.
func Of[T ~string](values []T) []string {
	out := make([]string, len(values))
	for i, v := range values {
		out[i] = string(v)
	}
	return out
}

// Returns the index of the first item whose key an earlier item has, or -1.
func FirstRepeat[T any, K ~string](items []T, key func(T) K) int {
	seen := map[K]bool{}
	for i, it := range items {
		k := key(it)
		if seen[k] {
			return i
		}
		seen[k] = true
	}
	return -1
}

// A name that can be a file name or a URL path segment as it is: a few
// lowercase letters, digits and dashes.
var slugFormat = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,62}$`)

// Returns s as a T. Errors when s is not a slug. The what parameter, such as
// "remote name", names s in the error.
func ParseSlug[T ~string](what, s string) (T, error) {
	if !slugFormat.MatchString(s) {
		return "", fmt.Errorf("invalid %s %q: must match %s", what, s, slugFormat)
	}
	return T(s), nil
}
