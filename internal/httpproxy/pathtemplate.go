package httpproxy

import (
	"fmt"
	"net/url"
	"slices"
	"strings"

	"github.com/nikicat/secrets-dispatcher/internal/approval"
	"github.com/nikicat/secrets-dispatcher/internal/strs"
)

// A URL path whose {name} segments are an operation's parameters, such as
// /repos/{owner}/{repo}. A {name} takes one segment, and a last {name*} takes
// the rest of the path (ADR 0019).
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
	value := strings.Join(m.rest[:n], "/")
	return pathMatch{append(m.params, approval.Param{Name: name, Values: []string{value}}), m.rest[n:]}, true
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

type paramSegment approval.ParamName

func (p paramSegment) match(m pathMatch) (pathMatch, bool) { return m.bind(approval.ParamName(p), 1) }
func (p paramSegment) param() (approval.ParamName, bool)   { return approval.ParamName(p), true }

func (p paramSegment) fill(params approval.Params) (requestPath, error) {
	name := approval.ParamName(p)
	return paramSegments(name, requestPath{paramValue(params, name)})
}

type restSegment approval.ParamName

// Refuses a part that holds an escaped slash, which the joined value could not
// tell from two parts (ADR 0019).
func (r restSegment) match(m pathMatch) (pathMatch, bool) {
	if len(m.rest) == 0 || slices.ContainsFunc(m.rest, holdsSlash) {
		return m, false
	}
	return m.bind(approval.ParamName(r), len(m.rest))
}

func holdsSlash(part string) bool { return strings.Contains(part, "/") }

func (r restSegment) param() (approval.ParamName, bool) { return approval.ParamName(r), true }

func (r restSegment) fill(params approval.Params) (requestPath, error) {
	name := approval.ParamName(r)
	return paramSegments(name, strings.Split(paramValue(params, name), "/"))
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

// Returns the path with a {name} value as one segment and a {name*} value
// split at its slashes, so that fill inverts match (ADR 0019). Errors when a
// parameter's segment is empty, . or .., which a server may resolve.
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
// literal, a whole {name} or a last {name*}, when a literal holds a bad escape,
// when a parameter's name is invalid, or when two parameters share a name.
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
	last := len(parts) - 1
	segments := make([]pathSegment, len(parts))
	var err error
	for i, part := range parts[:last] {
		if segments[i], err = templatePart(part).segment(); err != nil {
			return nil, err
		}
	}
	if segments[last], err = templatePart(parts[last]).lastSegment(); err != nil {
		return nil, err
	}
	return segments, uniqueParams(segments)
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

func (p templatePart) segment() (pathSegment, error) {
	if name, ok := p.restName(); ok {
		return nil, fmt.Errorf("{%s*} must be the last segment", name)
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

// Returns a {name*} part as a rest segment, and parses any other as segment
// does.
func (p templatePart) lastSegment() (pathSegment, error) {
	if name, ok := p.restName(); ok {
		n, err := parseParamName(name)
		return restSegment(n), err
	}
	return p.segment()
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
	m := pathMatch{rest: p}
	for _, segment := range t.segments {
		var ok bool
		if m, ok = segment.match(m); !ok {
			return nil, false
		}
	}
	return m.params, len(m.rest) == 0
}
