package approval

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/url"
	"strings"
)

// The request type of a request that the HTTP credential proxy sends on
// (ADR 0014).
const RequestTypeHTTP RequestType = "http_request"

// An HTTP method, such as GET.
type HTTPMethod string

// The host name of a URL, in lowercase, since host names are case-insensitive.
type HTTPHost struct{ name string }

func NewHTTPHost(name string) HTTPHost { return HTTPHost{strings.ToLower(name)} }

func (h HTTPHost) String() string                   { return h.name }
func (h HTTPHost) MarshalText() ([]byte, error)     { return []byte(h.name), nil }
func (h *HTTPHost) UnmarshalText(text []byte) error { *h = NewHTTPHost(string(text)); return nil }

// The path of a URL, without the query.
type HTTPPath string

// A URL that marshals as its text, and errors on decode when the text does not
// parse.
type HTTPURL struct{ url.URL }

func (u HTTPURL) MarshalText() ([]byte, error) { return []byte(u.String()), nil }

func (u *HTTPURL) UnmarshalText(text []byte) error {
	parsed, err := url.Parse(string(text))
	if err != nil {
		return err
	}
	u.URL = *parsed
	return nil
}

func (u HTTPURL) HTTPHost() HTTPHost { return NewHTTPHost(u.Hostname()) }
func (u HTTPURL) path() HTTPPath     { return HTTPPath(u.Path) }

// What an http_request request sends: the method, the URL and the body.
type HTTPRequestPayload struct {
	Method HTTPMethod `json:"method"`
	URL    HTTPURL    `json:"url"`
	// The body as JSON: a JSON body compacted, form fields as an object.
	// Absent when the body is empty, does not parse, or is of another type.
	Body json.RawMessage `json:"body,omitempty"`
}

func (HTTPRequestPayload) Type() RequestType { return RequestTypeHTTP }

// Returns the method, the host and the path.
func (p HTTPRequestPayload) Summary() string {
	return string(p.Method) + " " + p.URL.Host + p.URL.Path
}

// Returns the method, the URL and the body, indented.
func (p HTTPRequestPayload) Description() string {
	var d description
	d.field("Method", string(p.Method))
	d.field("URL", p.URL.String())
	var body bytes.Buffer
	if json.Indent(&body, p.Body, "", "  ") == nil {
		d.WriteString("Body:\n")
		d.indented("  ", body.String())
	}
	return d.text()
}

func (p HTTPRequestPayload) autoApproveScope() PayloadScope {
	return HTTPScope{Method: p.Method, Host: p.URL.HTTPHost(), Path: p.URL.path()}
}

// The http_request requests that an auto-approve rule covers: those with its
// method, host and path.
type HTTPScope struct {
	Method HTTPMethod `json:"method"`
	Host   HTTPHost   `json:"host"`
	Path   HTTPPath   `json:"path"`
}

func (s HTTPScope) covers(p Payload) bool {
	return p.autoApproveScope() == s
}

// Selects http_request requests by method, host and path. An omitted field
// constrains nothing.
type HTTPMatcher struct {
	Method Glob `yaml:"method,omitempty" json:"method,omitzero"`
	// Matched against the URL's host name in lowercase, without the port.
	Host Glob `yaml:"host,omitempty" json:"host,omitzero"`
	// Matched against the URL's path, where * stops at a slash.
	Path Glob `yaml:"path,omitempty" json:"path,omitzero"`
}

func (m *HTTPMatcher) matches(p Payload, _ RuleAction) bool {
	h, ok := p.(HTTPRequestPayload)
	if !ok {
		return false
	}
	return globMatches(m.Method, string(h.Method)) && globMatches(m.Host, h.URL.HTTPHost().String()) &&
		globMatches(m.Path, string(h.URL.path()))
}

// Checks whether g is unset or matches s.
func globMatches(g Glob, s string) bool {
	return g.IsZero() || g.Matches(s)
}

func (*HTTPMatcher) requestTypes() []RequestType { return []RequestType{RequestTypeHTTP} }
func (*HTTPMatcher) key() string                 { return "http" }

// Errors when the host pattern has an upper-case letter, which no host matches.
func (m *HTTPMatcher) validate() error {
	if h := m.Host.String(); h != strings.ToLower(h) {
		return fmt.Errorf("host %q has upper-case letters, but hosts are matched in lowercase", h)
	}
	return nil
}

func (m *HTTPMatcher) setKey(k *trustRuleKeys) { k.HTTP = m }
