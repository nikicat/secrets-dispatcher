package httpproxy

import (
	"bytes"
	"compress/gzip"
	"encoding/json"
	"fmt"
	"io"
	"mime"
	"net/http"
	"net/url"
	"slices"
	"strings"

	"github.com/nikicat/secrets-dispatcher/internal/approval"
	"github.com/nikicat/secrets-dispatcher/internal/texttmpl"
)

// An HTTP request to an API's host, with its whole body.
type httpRequest struct {
	method approval.HTTPMethod
	url    approval.HTTPURL
	// The path that the operations match. An alias may read it as another
	// path, and the URL keeps the path as it came (ADR 0019).
	path   requestPath
	header http.Header
	body   []byte
}

// Returns the HTTP request with its whole body. It reads req's body and puts it
// back, so that req can still be sent. The path is req's URL path, parsed.
// Errors when the method does not parse or the body cannot be read.
func newHTTPRequest(req *http.Request, path requestPath) (httpRequest, error) {
	var method approval.HTTPMethod
	if err := method.UnmarshalText([]byte(req.Method)); err != nil {
		return httpRequest{}, err
	}
	// ponytail: buffers the whole body, as ADR 0014 accepts; cap it if a push
	// outgrows memory.
	body, err := io.ReadAll(req.Body)
	if err != nil {
		return httpRequest{}, fmt.Errorf("reading the body: %w", err)
	}
	req.Body = io.NopCloser(bytes.NewReader(body))
	return httpRequest{method, approval.HTTPURL{URL: *req.URL}, path, req.Header, body}, nil
}

// Returns the approval payload of the HTTP request with its method and URL,
// which are its action and target until an operation names them.
func (r httpRequest) payload() approval.HTTPRequestPayload {
	return approval.HTTPRequestPayload{
		Method: r.method, URL: r.url,
		Action: approval.NewAction(string(r.method)), Target: approval.NewTargetName(r.url.Endpoint()),
	}
}

// The media type of a JSON body.
const jsonMediaType = "application/json"

// Returns the body as JSON: a JSON body compacted, form fields as an object.
// Returns nil when the body is empty, does not parse, or is of another type.
func (r httpRequest) json() json.RawMessage {
	if len(r.body) == 0 {
		return nil
	}
	mediaType, _, _ := mime.ParseMediaType(r.header.Get("Content-Type"))
	switch {
	case mediaType == jsonMediaType || strings.HasSuffix(mediaType, "+json"):
		var b bytes.Buffer
		if json.Compact(&b, r.body) != nil {
			return nil
		}
		return b.Bytes()
	case mediaType == "application/x-www-form-urlencoded":
		form, err := url.ParseQuery(string(r.body))
		if err != nil {
			return nil
		}
		fields := map[string]any{}
		for k, v := range form {
			if len(v) == 1 {
				fields[k] = v[0]
			} else {
				fields[k] = v
			}
		}
		data, _ := json.Marshal(fields)
		return data
	}
	return nil
}

// Returns the body with its content coding undone. Errors when the coding is
// other than gzip, or the gzip header does not parse.
func (r httpRequest) decodedBody() (io.Reader, error) {
	body := bytes.NewReader(r.body)
	switch coding := r.header.Get("Content-Encoding"); coding {
	case "":
		return body, nil
	case "gzip":
		zr, err := gzip.NewReader(body)
		if err != nil {
			return nil, err
		}
		return zr, nil
	default:
		return nil, fmt.Errorf("content encoding %q", coding)
	}
}

// Checks whether the HTTP request is a POST to a path that ends in the suffix.
func (r httpRequest) postsTo(suffix requestPath) bool {
	n := len(r.path) - len(suffix)
	return r.method == http.MethodPost && n >= 0 && slices.Equal(r.path[n:], suffix)
}

// A thing that an HTTP request's host and path select, such as an operation.
// Returns the path's parameters when the URL matches, or false.
type urlMatcher interface {
	at(r httpRequest) (approval.Params, bool)
}

var _ urlMatcher = Operation{}

// Returns the first operation that the filter admits and whose URL pattern
// matches the HTTP request, with the path's parameters, or false. The first
// match decides, so an operation listed earlier wins (ADR 0019).
func firstOperation[O urlMatcher](ops []O, r httpRequest, filter func(O) bool) (O, approval.Params, bool) {
	for _, o := range ops {
		if !filter(o) {
			continue
		}
		if params, ok := o.at(r); ok {
			return o, params, true
		}
	}
	var none O
	return none, nil, false
}

// An operation run with parameter values, such as issues.comment with
// owner=alice, and the fields that its approval shows.
type invocation struct {
	op     servedOperation
	params approval.Params
	shown  approval.ShownFields
}

// A wire protocol that some HTTP requests speak, such as git's. It knows its
// HTTP requests by the path that the server dispatches on, not by the body
// (ADR 0014).
type protocol interface {
	// Returns what the HTTP request runs, or false when the HTTP request does
	// not speak the protocol. Errors with noOperationError when it runs none of
	// the protocol's operations, and otherwise when its body does not decode
	// (ADR 0019).
	invocations(r httpRequest) ([]invocation, bool, error)
}

// What an operation's protocol matches in an HTTP request, such as push in
// {git: push} (ADR 0019).
type requestPattern interface {
	// Errors when the protocol does not accept the URL pattern.
	checkURL(u urlPattern) error
	// Adds the operation to the set's protocol for this pattern. The operation's
	// pattern is the receiver.
	addTo(s protocolSet, o servedOperation)
	// Sets the pattern's protocol key, such as git, in w.
	setIn(w *requestWire)
	// Returns the pattern in words, without a path, such as "git push",
	// "GraphQL mutation addComment" or "POST".
	describe() string
	// Returns the name by which the operation's templates read the shown
	// field, such as body.title (ADR 0019).
	shownName(f approval.FieldPath) texttmpl.Name
}

// An API's operations, each kept by its protocol.
type protocolSet struct {
	plain   *plainProtocol
	git     *gitProtocol
	graphQL *graphQLProtocol
}

func protocolsOf(ops []servedOperation) protocolSet {
	s := protocolSet{&plainProtocol{}, &gitProtocol{}, &graphQLProtocol{}}
	for _, o := range ops {
		o.pattern.addTo(s, o)
	}
	return s
}

// Returns what the HTTP request runs, as read by the protocol that claims it.
// The plain protocol claims what no other protocol does. Errors as
// protocol.invocations does.
func (s protocolSet) invocations(r httpRequest) ([]invocation, error) {
	for _, p := range []protocol{s.git, s.graphQL} {
		if invs, ok, err := p.invocations(r); ok {
			return invs, err
		}
	}
	invs, _, err := s.plain.invocations(r)
	return invs, err
}

// The refusal of an HTTP request that runs none of the operations of the
// protocol that it speaks (ADR 0019).
type noOperationError struct {
	// The operation to declare for the HTTP request (ADR 0019), named
	// draftName.
	draft Operation
}

func (e noOperationError) Error() string {
	return "no operation matches " + e.draft.pattern.describe() + " " + e.draft.URL.Path.String()
}

// Returns 403, and records the refusal in History with the draft.
func (e noOperationError) refuse(h clientHandler, r httpRequest, api *API) (int, []approval.RequestID) {
	return http.StatusForbidden, []approval.RequestID{h.refuse(r, api, e.draft)}
}

// Returns the noOperationError for the HTTP request. Its draft declares the
// request's host, its path as a literal and the given pattern.
func (r httpRequest) noOperation(pattern requestPattern) noOperationError {
	draft := Operation{Name: draftName, URL: urlPattern{Host: HostPattern{r.url.HTTPHost()}, Path: literalPath(r.path)}, pattern: pattern}
	return noOperationError{draft}
}

// The name of a drafted operation, which the user replaces.
const draftName OperationName = "TODO"

// Returns the text as one of the valid values. Errors when it is none of them,
// naming the valid values in sorted order.
func oneOf[T ~string](what string, text []byte, valid []T) (T, error) {
	if !slices.Contains(valid, T(text)) {
		return "", fmt.Errorf("unknown %s %q: must be one of %v", what, text, slices.Sorted(slices.Values(valid)))
	}
	return T(text), nil
}

// A key of a config wire that picks one variant, with the value it holds.
type variantKey[T any] struct {
	name  string
	named bool
	value T
}

// Returns a key whose value is the pattern p points to, named when p is set.
func keyOf[P requestPattern](name string, p *P) variantKey[requestPattern] {
	if p == nil {
		return variantKey[requestPattern]{name: name}
	}
	return variantKey[requestPattern]{name, true, *p}
}

// Returns the value of the one key that is named. Errors when none or several
// are, and the error lists the keys named and the keys accepted.
func oneVariant[T any](keys ...variantKey[T]) (T, error) {
	var named, accepted []string
	var value T
	for _, k := range keys {
		accepted = append(accepted, k.name)
		if k.named {
			named = append(named, k.name)
			value = k.value
		}
	}
	if len(named) != 1 {
		var zero T
		return zero, fmt.Errorf("the request must name one of %v, and names %v", accepted, named)
	}
	return value, nil
}
