package approval

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/url"
	"slices"
	"strings"

	"github.com/nikicat/secrets-dispatcher/internal/strs"
)

// The request type of a request that the HTTP credential proxy sends on
// (ADR 0014).
const RequestTypeHTTP RequestType = "http_request"

// An HTTP method, such as GET.
type HTTPMethod string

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

// Names an API that the HTTP proxy serves, such as github. It is a slug, since
// it names the API's CA in the proxy's URL path and its items in the backend
// (ADR 0014).
type HTTPAPIName string

func (n *HTTPAPIName) UnmarshalText(text []byte) (err error) {
	*n, err = strs.ParseSlug[HTTPAPIName]("API name", string(text))
	return err
}

// A field of a JSON body, as the names on the way to it joined by dots, such
// as input.body.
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

// A body field that an operation's approval shows, with its value.
type ShownField struct {
	Path  FieldPath       `json:"path"`
	Value json.RawMessage `json:"value"`
}

// An HTTP request as its approval shows it: the API's operation that it is,
// with its parameters and the body fields that the operation shows (ADR 0019).
type HTTPRequestPayload struct {
	// The API's name, a dot, and the name that the API gives the operation, such
	// as github.issues.comment (ADR 0020).
	Op OperationName `json:"operation"`
	// In the order of the operation's path template.
	PathParams Params       `json:"params,omitempty"`
	Shown      []ShownField `json:"shown,omitempty"`
	Method     HTTPMethod   `json:"method"`
	URL        HTTPURL      `json:"url"`
	// What a protocol decoder read in the body. Nil when no decoder did.
	Decoded DecodedBody `json:"-"`
}

func (HTTPRequestPayload) Type() RequestType          { return RequestTypeHTTP }
func (p HTTPRequestPayload) Operation() OperationName { return p.Op }

// Returns the path parameters, and the parameters that a decoder read.
func (p HTTPRequestPayload) Params() Params {
	if p.Decoded == nil {
		return p.PathParams
	}
	return append(slices.Clip(p.PathParams), p.Decoded.params()...)
}

// What a protocol decoder read in a request's body (ADR 0014). Each decoder's
// result is a variant.
type DecodedBody interface {
	kind() DecodedKind
	// Returns the words that the request's summary ends with.
	summary() string
	// Writes the lines that the request's description ends with.
	describe(d *description)
	// Returns the parameters that rules match on what the decoder read.
	params() Params
}

// Names a variant of DecodedBody on the wire.
type DecodedKind string

const (
	DecodedGraphQL DecodedKind = "graphql"
	DecodedGitPush DecodedKind = "git_push"
)

// Reads each variant's data on the wire.
var decodedKinds = map[DecodedKind]func(json.RawMessage) (DecodedBody, error){
	DecodedGraphQL: decodeAs[GraphQLOperation],
	DecodedGitPush: decodeAs[GitPush],
}

func decodeAs[T DecodedBody](data json.RawMessage) (DecodedBody, error) {
	var v T
	err := json.Unmarshal(data, &v)
	return v, err
}

// The JSON form of an HTTPRequestPayload: its fields, and the decoded body as
// its kind and its data.
type httpRequestWire struct {
	httpRequestFields
	Decoded *decodedWire `json:"decoded,omitempty"`
}

// HTTPRequestPayload without its JSON methods.
type httpRequestFields HTTPRequestPayload

type decodedWire struct {
	Kind DecodedKind     `json:"type"`
	Data json.RawMessage `json:"data"`
}

func (p HTTPRequestPayload) MarshalJSON() ([]byte, error) {
	w := httpRequestWire{httpRequestFields: httpRequestFields(p)}
	if p.Decoded != nil {
		data, err := json.Marshal(p.Decoded)
		if err != nil {
			return nil, err
		}
		w.Decoded = &decodedWire{Kind: p.Decoded.kind(), Data: data}
	}
	return json.Marshal(w)
}

// Errors when the decoded body is of a kind that this build does not know.
func (p *HTTPRequestPayload) UnmarshalJSON(data []byte) error {
	var w httpRequestWire
	if err := json.Unmarshal(data, &w); err != nil {
		return err
	}
	*p = HTTPRequestPayload(w.httpRequestFields)
	if w.Decoded == nil {
		return nil
	}
	decode, ok := decodedKinds[w.Decoded.Kind]
	if !ok {
		return fmt.Errorf("unknown decoded body %q", w.Decoded.Kind)
	}
	var err error
	p.Decoded, err = decode(w.Decoded.Data)
	return err
}

// Returns the operation and its path parameters, and what a decoder read.
func (p HTTPRequestPayload) Summary() string {
	words := []string{string(p.Op)}
	if len(p.PathParams) > 0 {
		words = append(words, p.PathParams.String())
	}
	if p.Decoded != nil {
		words = append(words, p.Decoded.summary())
	}
	return strings.Join(words, " ")
}

// Returns the operation, a line per path parameter and per shown field, the
// request's method and URL, and what a decoder read.
func (p HTTPRequestPayload) Description() string {
	var d description
	d.field("Operation", string(p.Op))
	for _, param := range p.PathParams {
		d.field(string(param.Name), strings.Join(param.Values, ", "))
	}
	for _, f := range p.Shown {
		d.json(string(f.Path), f.Value)
	}
	d.field("Request", string(p.Method)+" "+p.URL.String())
	if p.Decoded != nil {
		p.Decoded.describe(&d)
	}
	return d.text()
}

// Writes the JSON indented under the label, or nothing when it is empty.
func (d *description) json(label string, data json.RawMessage) {
	var b bytes.Buffer
	if json.Indent(&b, data, "", "  ") == nil {
		fmt.Fprintf(d, "%s:\n", label)
		d.indented("  ", b.String())
	}
}

// The kind of a GraphQL operation.
type GraphQLOperationType string

const (
	GraphQLQuery        GraphQLOperationType = "query"
	GraphQLMutation     GraphQLOperationType = "mutation"
	GraphQLSubscription GraphQLOperationType = "subscription"
)

var graphQLOperationTypes = []GraphQLOperationType{GraphQLQuery, GraphQLMutation, GraphQLSubscription}

// Errors when the text is not one of graphQLOperationTypes.
func (t *GraphQLOperationType) UnmarshalText(text []byte) error {
	if !slices.Contains(graphQLOperationTypes, GraphQLOperationType(text)) {
		return fmt.Errorf("unknown GraphQL operation %q: must be one of %v", text, graphQLOperationTypes)
	}
	*t = GraphQLOperationType(text)
	return nil
}

// The operation that a GraphQL request runs (ADR 0014).
type GraphQLOperation struct {
	Type GraphQLOperationType `json:"type"`
	// Empty for an anonymous operation.
	Name      GraphQLOperationName `json:"name,omitempty"`
	Variables json.RawMessage      `json:"variables,omitempty"`
}

// Returns the type and the name, such as "mutation AddComment".
func (o GraphQLOperation) String() string {
	return strings.TrimSpace(string(o.Type) + " " + string(o.Name))
}

func (GraphQLOperation) kind() DecodedKind { return DecodedGraphQL }
func (o GraphQLOperation) summary() string { return o.String() }
func (GraphQLOperation) params() Params    { return nil }

func (o GraphQLOperation) describe(d *description) {
	d.field("GraphQL", o.String())
	d.json("Variables", o.Variables)
}

// The name that a GraphQL document gives an operation, such as AddComment.
type GraphQLOperationName string

// The full name of a git ref, such as refs/heads/main.
type GitRefName string

// One ref that a git push updates. An all-zero Old creates the ref, and an
// all-zero New deletes it.
type GitRefUpdate struct {
	Ref GitRefName `json:"ref"`
	Old ObjectHash `json:"old"`
	New ObjectHash `json:"new"`
}

// The refs that a git push updates, at least one.
type GitPush []GitRefUpdate

func (GitPush) kind() DecodedKind { return DecodedGitPush }

// Returns the refs as the ref parameter, one value per ref.
func (g GitPush) params() Params {
	refs := make([]string, len(g))
	for i, u := range g {
		refs[i] = string(u.Ref)
	}
	return Params{{Name: ParamRef, Values: refs}}
}

// Returns the ref, or how many refs the push updates.
func (g GitPush) summary() string {
	if len(g) == 1 {
		return string(g[0].Ref)
	}
	return fmt.Sprintf("%d refs", len(g))
}

func (g GitPush) describe(d *description) {
	d.WriteString("Ref updates:\n")
	for _, u := range g {
		fmt.Fprintf(d, "  %s %s %s\n", u.Old, u.New, u.Ref)
	}
}
