package httpproxy

import (
	"encoding/json"
	"fmt"
	"maps"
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
	return u.Path.match(r.url.Path)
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
// /repos/{owner}/{repo} (ADR 0019). A parameter matches one whole segment.
type PathTemplate struct {
	text     string
	segments []pathSegment
}

// A segment of a path template, either a literal or a parameter.
type pathSegment interface {
	// Returns the params with the segment's own when it matches the part of
	// a path, or false.
	match(part string, params approval.Params) (approval.Params, bool)
}

type literalSegment string

func (l literalSegment) match(part string, params approval.Params) (approval.Params, bool) {
	return params, part == string(l)
}

// A parameter matches no empty segment.
type paramSegment approval.ParamName

func (p paramSegment) match(part string, params approval.Params) (approval.Params, bool) {
	return append(params, approval.Param{Name: approval.ParamName(p), Values: []string{part}}), part != ""
}

// Returns the parts of a path between its slashes, past a leading one. Callers
// that require the leading slash check it themselves.
func pathParts(path string) []string {
	return strings.Split(strings.TrimPrefix(path, "/"), "/")
}

// Returns the template that matches only the path. A part of the path that
// looks like a {name} stays a literal.
func literalPath(path string) PathTemplate {
	t := PathTemplate{text: path}
	for _, part := range pathParts(path) {
		t.segments = append(t.segments, literalSegment(part))
	}
	return t
}

func (t PathTemplate) IsZero() bool                 { return t.text == "" }
func (t PathTemplate) String() string               { return t.text }
func (t PathTemplate) MarshalText() ([]byte, error) { return []byte(t.text), nil }

// Errors when the text does not start with a slash, when a segment holds a
// brace but is not one {name}, or when two parameters share a name.
func (t *PathTemplate) UnmarshalText(text []byte) error {
	s := string(text)
	if !strings.HasPrefix(s, "/") {
		return fmt.Errorf("path %q does not start with /", s)
	}
	var segments []pathSegment
	for _, part := range pathParts(s) {
		if !strings.HasPrefix(part, "{") || !strings.HasSuffix(part, "}") {
			if strings.ContainsAny(part, "{}") {
				return fmt.Errorf("path %q: segment %q must be a whole {name}", s, part)
			}
			segments = append(segments, literalSegment(part))
			continue
		}
		var name approval.ParamName
		if err := name.UnmarshalText([]byte(part[1 : len(part)-1])); err != nil {
			return fmt.Errorf("path %q: %w", s, err)
		}
		if slices.Contains(segments, pathSegment(paramSegment(name))) {
			return fmt.Errorf("path %q: parameter %s appears twice", s, name)
		}
		segments = append(segments, paramSegment(name))
	}
	*t = PathTemplate{text: s, segments: segments}
	return nil
}

// Returns the parameters of the path, in the template's order, or false when
// the template does not match it.
func (t PathTemplate) match(path string) (approval.Params, bool) {
	parts := pathParts(path)
	if !strings.HasPrefix(path, "/") || len(parts) != len(t.segments) {
		return nil, false
	}
	var params approval.Params
	for i, seg := range t.segments {
		var ok bool
		if params, ok = seg.match(parts[i], params); !ok {
			return nil, false
		}
	}
	return params, true
}
