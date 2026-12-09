package httpproxy

import (
	"encoding/json"
	"fmt"
	"maps"
	"net/url"
	"slices"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/nikicat/secrets-dispatcher/internal/approval"
)

// An action of an API, such as issues.comment. A proxied request reaches the
// approver only as one of its API's operations (ADR 0019).
type Operation struct {
	Name approval.OperationName
	URL  urlPattern
	// The body fields that the operation's approval shows.
	Show []approval.FieldPath
	// The key of the request that names the operation's protocol, such as git,
	// and its value, such as push, which the protocol reads.
	protocol protocolKey
	pattern  yaml.Node
}

type urlPattern struct {
	Host HostPattern
	// The zero path matches every path.
	Path PathTemplate
}

// Returns the path's parameters when the pattern matches the HTTP request's
// host and path, or false.
func (u urlPattern) at(r httpRequest) (approval.Params, bool) {
	if !u.Host.admits(r.url.HTTPHost()) {
		return nil, false
	}
	if u.Path.IsZero() {
		return nil, true
	}
	return u.Path.match(r.path)
}

// The keys of an operation's request that every protocol has.
const (
	hostKey = "host"
	pathKey = "path"
)

// An operation as the config spells it. Its request has a host, a path, and
// one protocol key. R is yaml.Node when read and any when written.
type operationWire[R any] struct {
	Name    approval.OperationName `yaml:"name"`
	Request map[string]R           `yaml:"request"`
	Show    []approval.FieldPath   `yaml:"show,omitempty"`
}

func (o Operation) MarshalYAML() (any, error) {
	request := map[string]any{string(o.protocol): &o.pattern}
	if !o.URL.Host.IsZero() {
		request[hostKey] = o.URL.Host
	}
	if !o.URL.Path.IsZero() {
		request[pathKey] = o.URL.Path
	}
	return operationWire[any]{o.Name, request, o.Show}, nil
}

// Errors when the request names no protocol key or several, or when the
// protocol does not read its value.
func (o *Operation) UnmarshalYAML(node *yaml.Node) error {
	var w operationWire[yaml.Node]
	if err := node.Decode(&w); err != nil {
		return err
	}
	*o = Operation{Name: w.Name, Show: w.Show}
	if n, ok := w.Request[hostKey]; ok {
		if err := n.Decode(&o.URL.Host); err != nil {
			return err
		}
	}
	if n, ok := w.Request[pathKey]; ok {
		if err := n.Decode(&o.URL.Path); err != nil {
			return err
		}
	}
	delete(w.Request, hostKey)
	delete(w.Request, pathKey)
	if len(w.Request) != 1 {
		return fmt.Errorf("%s: the request must name one of %v, and names %v", o.Name, protocolKeys(), slices.Sorted(maps.Keys(w.Request)))
	}
	for key, value := range w.Request {
		o.protocol, o.pattern = protocolKey(key), value
	}
	_, err := protocolsOf([]Operation{*o})
	return err
}

// Errors when the name or the protocol is missing, or when the host is not
// one of the API's hosts.
func (o Operation) validate(hosts []approval.HTTPHost) error {
	switch {
	case o.Name == "":
		return fmt.Errorf("no name")
	case o.protocol == "":
		return fmt.Errorf("%s: no request", o.Name)
	case !o.URL.Host.in(hosts):
		return fmt.Errorf("%s: host %s is not one of the API's hosts", o.Name, o.URL.Host)
	}
	return nil
}

func (o Operation) at(r httpRequest) (approval.Params, bool) { return o.URL.at(r) }

// Returns the fields of the JSON body that the operation shows, leaving out
// those the body does not have.
func (o Operation) shown(body json.RawMessage) approval.ShownFields {
	var shown approval.ShownFields
	for _, path := range o.Show {
		if value, ok := path.In(body); ok {
			shown = append(shown, approval.ShownField{Path: path, Value: value})
		}
	}
	return shown
}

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

type paramSegment approval.ParamName

func (p paramSegment) match(m pathMatch) (pathMatch, bool) { return m.bind(approval.ParamName(p), 1) }
func (p paramSegment) param() (approval.ParamName, bool)   { return approval.ParamName(p), true }

type restSegment approval.ParamName

func (r restSegment) match(m pathMatch) (pathMatch, bool) {
	if len(m.rest) == 0 {
		return m, false
	}
	return m.bind(approval.ParamName(r), len(m.rest))
}

func (r restSegment) param() (approval.ParamName, bool) { return approval.ParamName(r), true }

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
	var text strings.Builder
	var segments []pathSegment
	for _, segment := range p {
		text.WriteByte('/')
		text.WriteString(url.PathEscape(segment))
		segments = append(segments, literalSegment(segment))
	}
	return PathTemplate{text: text.String(), segments: segments}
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

func uniqueParams(segments []pathSegment) error {
	var names []approval.ParamName
	for _, segment := range segments {
		name, ok := segment.param()
		if !ok {
			continue
		}
		if slices.Contains(names, name) {
			return fmt.Errorf("parameter %s appears twice", name)
		}
		names = append(names, name)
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
