package approval

import (
	"encoding/json"
	"fmt"
	"log/slog"
	"net/url"
	"strings"

	"github.com/nikicat/secrets-dispatcher/internal/strs"
)

// The request type of a request that the HTTP credential proxy sends on
// (ADR 0014).
const RequestTypeHTTP RequestType = "http_request"

// An HTTP method, such as GET.
type HTTPMethod string

// Errors when the text is empty or not in upper case.
func (m *HTTPMethod) UnmarshalText(text []byte) error {
	if len(text) == 0 || string(text) != strings.ToUpper(string(text)) {
		return fmt.Errorf("method %q is empty or not in upper case", text)
	}
	*m = HTTPMethod(text)
	return nil
}

// The host name of a URL, in lowercase, since host names are case-insensitive.
type HTTPHost struct{ name string }

func NewHTTPHost(name string) HTTPHost { return HTTPHost{strings.ToLower(name)} }

func (h HTTPHost) IsZero() bool                     { return h.name == "" }
func (h HTTPHost) String() string                   { return h.name }
func (h HTTPHost) MarshalText() ([]byte, error)     { return []byte(h.name), nil }
func (h *HTTPHost) UnmarshalText(text []byte) error { *h = NewHTTPHost(string(text)); return nil }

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

// Returns the URL without its user info, query and fragment, since any of them
// can carry a secret.
func (u HTTPURL) Endpoint() string {
	return (&url.URL{Scheme: u.Scheme, Host: u.Host, Path: u.Path, RawPath: u.RawPath}).String()
}

// Names an API that the HTTP proxy serves, such as github. It is a slug, since
// it names the API's CA in the proxy's URL path and its items in the backend
// (ADR 0014).
type HTTPAPIName string

func (n *HTTPAPIName) UnmarshalText(text []byte) (err error) {
	*n, err = strs.ParseSlug[HTTPAPIName]("API name", string(text))
	return err
}

// Names a field that an approval shows. A body field is the names on the way
// to it joined by dots, such as input.body. A protocol names its own, such as
// ref updates (ADR 0019).
type FieldPath string

// Returns the value at the path in the JSON body, or false when the body has
// no such field.
func (f FieldPath) In(body json.RawMessage) (json.RawMessage, bool) {
	value := body
	for name := range strings.SplitSeq(string(f), ".") {
		var object map[string]json.RawMessage
		if json.Unmarshal(value, &object) != nil {
			return nil, false
		}
		if value = object[name]; value == nil {
			return nil, false
		}
	}
	return value, true
}

// A field that an operation's approval shows, with its value. A protocol can
// add one, such as a push's ref updates (ADR 0019).
type ShownField struct {
	Path  FieldPath       `json:"path"`
	Value json.RawMessage `json:"value"`
}

// Returns a JSON string's value without its quotes, and any other value as its JSON text.
func (f ShownField) Text() string {
	var s string
	if json.Unmarshal(f.Value, &s) == nil {
		return s
	}
	return string(f.Value)
}

type ShownFields []ShownField

// The most characters of a shown field's value in the log.
const maxLoggedFieldRunes = 100

// Returns each field's text, cut to maxLoggedFieldRunes, under its path.
func (fs ShownFields) LogValue() slog.Value {
	attrs := make([]slog.Attr, len(fs))
	for i, f := range fs {
		attrs[i] = slog.String(string(f.Path), strs.Truncate(f.Text(), maxLoggedFieldRunes))
	}
	return slog.GroupValue(attrs...)
}

// One operation that an HTTP request runs, as its approval shows it. An HTTP
// request that runs none of its API's operations is refused unasked, and its
// payload carries a Draft instead of an operation (ADR 0019).
type HTTPRequestPayload struct {
	// The API's name, a dot, and the name that the API gives the operation, such
	// as github.issues.comment (ADR 0020). Empty when Draft is set.
	Op OperationName `json:"operation"`
	// The path template's parameters come first, in its order.
	Parameters Params        `json:"params,omitempty"`
	Shown      ShownFields   `json:"shown,omitempty"`
	Method     HTTPMethod    `json:"method"`
	URL        HTTPURL       `json:"url"`
	Draft      *HTTPDraft    `json:"draft,omitempty"`
	Text       OperationText `json:"text,omitzero"`
}

// The texts that an operation's templates make of a request, each empty when
// the operation has no such template.
type OperationText struct {
	// Replaces the default summary. HTTPRequestPayload.Summary cuts it to one line.
	Summary string `json:"summary,omitempty"`
	// The lines that replace the default description.
	Description string `json:"description,omitempty"`
}

// The operation and the rule that the user can add to the config to let
// through an HTTP request that runs none of its API's operations (ADR 0019).
// Each names the operation with a placeholder that the user replaces.
type HTTPDraft struct {
	// The API whose operations the operation goes under.
	API       HTTPAPIName `json:"api"`
	Operation ConfigYAML  `json:"operation"`
	Rule      ConfigYAML  `json:"rule"`
}

// YAML text that the user can paste into the config.
type ConfigYAML string

func (HTTPRequestPayload) Type() RequestType          { return RequestTypeHTTP }
func (p HTTPRequestPayload) Operation() OperationName { return p.Op }

func (p HTTPRequestPayload) Params() Params { return p.Parameters }

func (p HTTPRequestPayload) shown() ShownFields { return p.Shown }

// Returns the operation's summary text, or else the operation and its
// parameters, or the HTTP method and endpoint when the request runs no operation.
func (p HTTPRequestPayload) Summary() string {
	switch {
	case p.Text.Summary != "":
		return summaryLine(p.Text.Summary)
	case p.runsNoOperation():
		return summaryLine(string(p.Method) + " " + p.URL.Endpoint())
	}
	return summaryLine(string(p.Op) + " " + p.Parameters.String())
}

// Returns the operation's description text, or else one line per shown field.
func (p HTTPRequestPayload) Description() string {
	var d description
	if p.Text.Description != "" {
		d.text(p.Text.Description)
		return d.String()
	}
	for _, f := range p.Shown {
		d.field(string(f.Path), strs.OneLine(f.Text()))
	}
	return d.String()
}

func (p HTTPRequestPayload) runsNoOperation() bool { return p.Draft != nil }
