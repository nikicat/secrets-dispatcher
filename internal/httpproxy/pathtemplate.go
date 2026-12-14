package httpproxy

import (
	"errors"
	"fmt"
	"net/url"
	"slices"
	"strings"

	"github.com/nikicat/secrets-dispatcher/internal/approval"
	"github.com/nikicat/secrets-dispatcher/internal/strs"
)

// A URL path whose {name} and {name*} segments are an operation's parameters,
// such as /repos/{owner}/{repo} (ADR 0019).
type PathTemplate struct {
	text     string
	segments []pathSegment
}

type pathSegment interface {
	// Returns the match after the segment takes its parts from the start of
	// the path that is left, or false.
	match(m pathMatch) (pathMatch, bool)
	// Returns the segment's parameter name, or false for a literal.
	param() (approval.ParamName, bool)
	// Returns the segments that stand in the segment's place, or the error of
	// paramSegments.
	fill(params approval.Params) (requestPath, error)
	// Returns the segment as a {name*}, or false.
	rest() (restSegment, bool)
}

// A path template's match so far.
type pathMatch struct {
	params approval.Params
	rest   requestPath
}

// Returns the match with the next n parts taken as the named parameter, joined
// with slashes, or false when fewer than n parts are left or one is empty.
func (m pathMatch) bind(name approval.ParamName, n int) (pathMatch, bool) {
	if len(m.rest) < n || slices.Contains(m.rest[:n], "") {
		return m, false
	}
	return m.take(name, n, strings.Join(m.rest[:n], "/")), true
}

// Returns the match with the value bound to the named parameter and the next n
// parts consumed.
func (m pathMatch) take(name approval.ParamName, n int, value string) pathMatch {
	return pathMatch{append(m.params, approval.Param{Name: name, Values: []string{value}}), m.rest[n:]}
}

type literalSegment string

func (l literalSegment) match(m pathMatch) (pathMatch, bool) {
	if len(m.rest) == 0 || m.rest[0] != string(l) {
		return m, false
	}
	m.rest = m.rest[1:]
	return m, true
}

func (literalSegment) param() (approval.ParamName, bool) { return "", false }

func (l literalSegment) fill(approval.Params) (requestPath, error) {
	return requestPath{string(l)}, nil
}

func (literalSegment) rest() (restSegment, bool) { return restSegment{}, false }

type paramSegment approval.ParamName

func (p paramSegment) match(m pathMatch) (pathMatch, bool) { return m.bind(approval.ParamName(p), 1) }
func (p paramSegment) param() (approval.ParamName, bool)   { return approval.ParamName(p), true }

func (p paramSegment) fill(params approval.Params) (requestPath, error) {
	name := approval.ParamName(p)
	return paramSegments(name, requestPath{paramValue(params, name)})
}

func (paramSegment) rest() (restSegment, bool) { return restSegment{}, false }

// A {name*} segment, which takes one or more parts, or none at the end of a
// path (ADR 0019).
type restSegment struct {
	name approval.ParamName
	// How many one-part segments follow it in its template.
	after int
}

// Takes all but the last after parts. Of several parts, refuses one that holds
// an escaped slash, which the joined value could not tell from two.
func (r restSegment) match(m pathMatch) (pathMatch, bool) {
	if r.trailing() && m.rest.blank() {
		return m.take(r.name, len(m.rest), ""), true
	}
	n := len(m.rest) - r.after
	if n < 1 || n > 1 && slices.ContainsFunc(m.rest[:n], holdsSlash) {
		return m, false
	}
	return m.bind(r.name, n)
}

func holdsSlash(part string) bool { return strings.Contains(part, "/") }

func (r restSegment) param() (approval.ParamName, bool) { return r.name, true }

func (r restSegment) trailing() bool { return r.after == 0 }

func (r restSegment) rest() (restSegment, bool) { return r, true }

func (r restSegment) fill(params approval.Params) (requestPath, error) {
	value := paramValue(params, r.name)
	if r.trailing() && value == "" {
		return nil, nil
	}
	return paramSegments(r.name, strings.Split(value, "/"))
}

// Returns the parameter's one value, or "" when params lacks it.
func paramValue(params approval.Params, name approval.ParamName) string {
	values := params.Values(name)
	if len(values) == 0 {
		return ""
	}
	return values[0]
}

// Returns the parts as the named parameter's segments. Errors when a part is
// empty, . or .., which a server may resolve.
func paramSegments(name approval.ParamName, parts requestPath) (requestPath, error) {
	for _, part := range parts {
		if part == "" || part == "." || part == ".." {
			return nil, fmt.Errorf("%s holds %q, which cannot be a path segment", name, part)
		}
	}
	return parts, nil
}

// Returns the parts of a path between its slashes. Errors when the path does
// not start with a slash.
func pathParts(path string) ([]string, error) {
	rest, ok := strings.CutPrefix(path, "/")
	if !ok {
		return nil, fmt.Errorf("path %q does not start with /", path)
	}
	return strings.Split(rest, "/"), nil
}

// A request's URL path as its segments, each unescaped. An escaped slash stays
// inside its segment (ADR 0019).
type requestPath []string

// Reports whether the path holds no part, or only the empty one that a trailing
// slash leaves.
func (p requestPath) blank() bool { return len(p) == 0 || len(p) == 1 && p[0] == "" }

// Returns the URL's path, split as the client escaped it. Errors when the path
// does not start with a slash.
func parseRequestPath(u *url.URL) (requestPath, error) {
	escaped := u.EscapedPath()
	// EscapedPath ignores a RawPath that holds a character such as { and
	// escapes Path, which has lost its escaped slashes.
	if path, err := url.PathUnescape(u.RawPath); err == nil && path == u.Path {
		escaped = u.RawPath
	}
	parts, err := pathParts(escaped)
	if err != nil {
		return nil, err
	}
	p := requestPath(parts)
	for i, segment := range p {
		if p[i], err = url.PathUnescape(segment); err != nil {
			return nil, err
		}
	}
	return p, nil
}

// Returns the path with each segment unescaped, except that a slash inside a
// segment stays %2F.
func (p requestPath) String() string {
	var b strings.Builder
	for _, segment := range p {
		b.WriteByte('/')
		b.WriteString(strings.ReplaceAll(segment, "/", "%2F"))
	}
	return b.String()
}

// Returns the template that matches only the path. A segment that looks like a
// {name} stays a literal.
func literalPath(p requestPath) PathTemplate {
	var segments []pathSegment
	for _, segment := range p {
		segments = append(segments, literalSegment(segment))
	}
	return PathTemplate{text: p.escaped(), segments: segments}
}

// Returns the path that the parameters fill in (ADR 0019). Errors as
// paramSegments does.
func (t PathTemplate) fill(params approval.Params) (requestPath, error) {
	var p requestPath
	for _, segment := range t.segments {
		parts, err := segment.fill(params)
		if err != nil {
			return nil, err
		}
		p = append(p, parts...)
	}
	return p, nil
}

// Returns the path as a URL's path, each segment escaped.
func (p requestPath) escaped() string {
	var b strings.Builder
	for _, segment := range p {
		b.WriteByte('/')
		b.WriteString(url.PathEscape(segment))
	}
	return b.String()
}

// Returns a URL with only its path set, so that an escaped slash stays inside
// its segment.
func (p requestPath) url() *url.URL {
	return &url.URL{Path: "/" + strings.Join(p, "/"), RawPath: p.escaped()}
}

func (t PathTemplate) IsZero() bool                 { return t.text == "" }
func (t PathTemplate) String() string               { return t.text }
func (t PathTemplate) MarshalText() ([]byte, error) { return []byte(t.text), nil }

// Errors when the text does not start with a slash, when a segment is not a
// literal, a whole {name} or a whole {name*}, when the path holds two {name*},
// when a literal holds a bad escape, when a parameter's name is invalid, or
// when two parameters share a name.
func (t *PathTemplate) UnmarshalText(text []byte) error {
	s := string(text)
	parts, err := pathParts(s)
	if err != nil {
		return err
	}
	segments, err := parseSegments(parts)
	if err != nil {
		return fmt.Errorf("path %q: %w", s, err)
	}
	*t = PathTemplate{text: s, segments: segments}
	return nil
}

func parseSegments(parts []string) ([]pathSegment, error) {
	if i := slices.IndexFunc(parts, isRest); i >= 0 && slices.ContainsFunc(parts[i+1:], isRest) {
		return nil, errors.New("a path may hold only one {name*}")
	}
	segments := make([]pathSegment, len(parts))
	for i, part := range parts {
		var err error
		if segments[i], err = templatePart(part).segment(len(parts) - 1 - i); err != nil {
			return nil, err
		}
	}
	return segments, uniqueParams(segments)
}

func isRest(part string) bool {
	_, ok := templatePart(part).restName()
	return ok
}

// Returns the names of the template's parameters, in order.
func (t PathTemplate) params() []approval.ParamName {
	return paramNames(t.segments)
}

func paramNames(segments []pathSegment) []approval.ParamName {
	var names []approval.ParamName
	for _, segment := range segments {
		if name, ok := segment.param(); ok {
			names = append(names, name)
		}
	}
	return names
}

func uniqueParams(segments []pathSegment) error {
	names := paramNames(segments)
	if i := strs.FirstRepeat(names, func(n approval.ParamName) approval.ParamName { return n }); i >= 0 {
		return fmt.Errorf("parameter %s appears twice", names[i])
	}
	return nil
}

// One segment of a path template's text, between two slashes.
type templatePart string

// Returns the part as a segment followed in its template by after segments.
func (p templatePart) segment(after int) (pathSegment, error) {
	if name, ok := p.restName(); ok {
		n, err := parseParamName(name)
		return restSegment{n, after}, err
	}
	if name, ok := p.braced(); ok {
		n, err := parseParamName(name)
		return paramSegment(n), err
	}
	if strings.ContainsAny(string(p), "{}") {
		return nil, fmt.Errorf("segment %q must be a whole {name}", string(p))
	}
	literal, err := url.PathUnescape(string(p))
	return literalSegment(literal), err
}

// Returns the text between the braces of a {name} part, or false.
func (p templatePart) braced() (string, bool) {
	inner, ok := strings.CutPrefix(string(p), "{")
	if !ok {
		return "", false
	}
	return strings.CutSuffix(inner, "}")
}

// Returns the name of a {name*} part, or false.
func (p templatePart) restName() (string, bool) {
	name, ok := p.braced()
	if !ok {
		return "", false
	}
	return strings.CutSuffix(name, "*")
}

func parseParamName(text string) (approval.ParamName, error) {
	var name approval.ParamName
	err := name.UnmarshalText([]byte(text))
	return name, err
}

// Returns the path's parameters, in the template's order, or false when the
// template does not match it.
func (t PathTemplate) match(p requestPath) (approval.Params, bool) {
	m, ok := t.matchPrefix(p)
	return m.params, ok && len(m.rest) == 0
}

// Returns the parameters of the start of the path that the template matches,
// and the rest of the path, or false.
func (t PathTemplate) matchPrefix(p requestPath) (pathMatch, bool) {
	m := pathMatch{rest: p}
	for _, segment := range t.segments {
		var ok bool
		if m, ok = segment.match(m); !ok {
			return pathMatch{}, false
		}
	}
	return m, true
}

// Returns the template's {name*} segment, or false.
func (t PathTemplate) rest() (restSegment, bool) {
	for _, segment := range t.segments {
		if r, ok := segment.rest(); ok {
			return r, true
		}
	}
	return restSegment{}, false
}
