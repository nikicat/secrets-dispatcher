package httpproxy

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"

	"github.com/nikicat/secrets-dispatcher/internal/approval"
)

// An operation that an API declares. A request to the API is the first
// operation whose request pattern it matches, and a request that matches none
// is refused (ADR 0019).
type Operation struct {
	Name    approval.OperationName `yaml:"name"`
	Request RequestPattern         `yaml:"request"`
	// The body fields that the operation's approval shows.
	Show []approval.FieldPath `yaml:"show,omitempty"`
}

// The requests that an operation covers.
type RequestPattern struct {
	Method approval.HTTPMethod `yaml:"method"`
	// The zero host matches every host of the API.
	Host approval.HTTPHost `yaml:"host,omitempty"`
	Path PathTemplate      `yaml:"path"`
}

// Errors when a field is missing, when the method is not in upper case, or
// when the host is not one of the API's hosts.
func (o Operation) validate(hosts []approval.HTTPHost) error {
	r := o.Request
	switch {
	case o.Name == "":
		return fmt.Errorf("no name")
	case r.Method == "" || string(r.Method) != strings.ToUpper(string(r.Method)):
		return fmt.Errorf("%s: method %q is empty or not in upper case", o.Name, r.Method)
	case r.Path.IsZero():
		return fmt.Errorf("%s: no path", o.Name)
	case !r.Host.IsZero() && !slices.Contains(hosts, r.Host):
		return fmt.Errorf("%s: host %s is not one of the API's hosts", o.Name, r.Host)
	}
	return nil
}

// Returns the parameters of a request to the host that the pattern matches,
// or false.
func (r RequestPattern) match(method string, host approval.HTTPHost, path string) (approval.Params, bool) {
	if string(r.Method) != method || !r.Host.IsZero() && r.Host != host {
		return nil, false
	}
	return r.Path.match(path)
}

// Returns the fields of the JSON body that the operation shows, leaving out
// those the body does not have.
func (o Operation) shown(body json.RawMessage) []approval.ShownField {
	var shown []approval.ShownField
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

// A segment of a path template: a literal, or the parameter that it names.
type pathSegment struct {
	literal string
	param   approval.ParamName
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
	for part := range strings.SplitSeq(s[1:], "/") {
		if !strings.HasPrefix(part, "{") || !strings.HasSuffix(part, "}") {
			if strings.ContainsAny(part, "{}") {
				return fmt.Errorf("path %q: segment %q must be a whole {name}", s, part)
			}
			segments = append(segments, pathSegment{literal: part})
			continue
		}
		var name approval.ParamName
		if err := name.UnmarshalText([]byte(part[1 : len(part)-1])); err != nil {
			return fmt.Errorf("path %q: %w", s, err)
		}
		if slices.ContainsFunc(segments, func(seg pathSegment) bool { return seg.param == name }) {
			return fmt.Errorf("path %q: parameter %s appears twice", s, name)
		}
		segments = append(segments, pathSegment{param: name})
	}
	*t = PathTemplate{text: s, segments: segments}
	return nil
}

// Returns the parameters of the path, in the template's order, or false when
// the template does not match it. A parameter matches no empty segment.
func (t PathTemplate) match(path string) (approval.Params, bool) {
	parts := strings.Split(strings.TrimPrefix(path, "/"), "/")
	if !strings.HasPrefix(path, "/") || len(parts) != len(t.segments) {
		return nil, false
	}
	var params approval.Params
	for i, seg := range t.segments {
		switch {
		case seg.param == "" && parts[i] != seg.literal:
			return nil, false
		case seg.param != "" && parts[i] == "":
			return nil, false
		case seg.param != "":
			params = append(params, approval.Param{Name: seg.param, Values: []string{parts[i]}})
		}
	}
	return params, true
}
