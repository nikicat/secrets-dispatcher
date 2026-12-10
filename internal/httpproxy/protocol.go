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
)

// An HTTP request to an API's host, with its whole body.
type httpRequest struct {
	method approval.HTTPMethod
	url    approval.HTTPURL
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
		Act: approval.NewAction(string(r.method)), Tgt: approval.NewTargetName(r.url.Endpoint()),
	}
}

// Returns the body as JSON: a JSON body compacted, form fields as an object.
// Returns nil when the body is empty, does not parse, or is of another type.
func (r httpRequest) json() json.RawMessage {
	if len(r.body) == 0 {
		return nil
	}
	mediaType, _, _ := mime.ParseMediaType(r.header.Get("Content-Type"))
	switch {
	case mediaType == "application/json" || strings.HasSuffix(mediaType, "+json"):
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
func (r httpRequest) postsTo(suffix string) bool {
	return r.method == http.MethodPost && strings.HasSuffix(r.path.String(), suffix)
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
	op     Operation
	params approval.Params
	shown  approval.ShownFields
}

// Returns the parameters that the operation's path names.
func (inv invocation) pathParams() approval.Params {
	names := inv.op.URL.Path.params()
	return slices.DeleteFunc(slices.Clone(inv.params), func(p approval.Param) bool { return !slices.Contains(names, p.Name) })
}

// A wire protocol that some HTTP requests speak, such as git's. It knows its
// HTTP requests by the path that the server dispatches on, not by the body
// (ADR 0014).
type protocol interface {
	// Errors when the operation's protocol value is not one that the protocol
	// reads.
	add(o Operation) error
	// Returns what the HTTP request runs, or false when the HTTP request does
	// not speak the protocol. Errors with noOperationError when it runs none of
	// the protocol's operations, and otherwise when its body does not decode
	// (ADR 0019).
	invocations(r httpRequest) ([]invocation, bool, error)
}

// The key of an operation's request that names the operation's protocol, such
// as git in {git: push}.
type protocolKey string

// The constructors of the protocols other than the plain one, by key.
var protocols = map[protocolKey]func() protocol{}

func registerProtocol(key protocolKey, newProtocol func() protocol) { protocols[key] = newProtocol }

// The key of a plain HTTP request, which names its method, as in
// {method: POST} (ADR 0019).
const plainKey protocolKey = "method"

// An API's operations, each kept by the protocol that its request names.
type protocolSet struct {
	byKey map[protocolKey]protocol
	plain *plainProtocol
}

// Errors when an operation names no protocol key, or as protocol.add does.
func protocolsOf(ops []Operation) (protocolSet, error) {
	s := protocolSet{byKey: map[protocolKey]protocol{}, plain: &plainProtocol{}}
	for key, newProtocol := range protocols {
		s.byKey[key] = newProtocol()
	}
	for _, o := range ops {
		if err := s.add(o); err != nil {
			return protocolSet{}, fmt.Errorf("%s: %w", o.Name, err)
		}
	}
	return s, nil
}

func (s protocolSet) add(o Operation) error {
	if o.protocol == plainKey {
		return s.plain.add(o)
	}
	p, ok := s.byKey[o.protocol]
	if !ok {
		return fmt.Errorf("the request names no protocol: it needs one of %v", protocolKeys())
	}
	return p.add(o)
}

// Returns the keys that name a protocol in an operation's request.
func protocolKeys() []protocolKey {
	keys := []protocolKey{plainKey}
	for key := range protocols {
		keys = append(keys, key)
	}
	slices.Sort(keys)
	return keys
}

// Returns what the HTTP request runs, as read by the protocol that claims it.
// Errors as protocol.invocations does.
func (s protocolSet) invocations(r httpRequest) ([]invocation, error) {
	for _, p := range s.byKey {
		if invs, ok, err := p.invocations(r); ok {
			return invs, err
		}
	}
	invs, _, err := s.plain.invocations(r)
	return invs, err
}

// Errors when an HTTP request runs none of the operations of the protocol
// that it speaks.
type noOperationError struct {
	// The HTTP request in words, without its path, such as "GraphQL mutation
	// addComment".
	what string
	// The operation to declare for the HTTP request (ADR 0019), named
	// draftName.
	draft Operation
}

func (e noOperationError) Error() string {
	return "no operation matches " + e.what + " " + e.draft.URL.Path.String()
}

// Returns the noOperationError for the HTTP request. Its draft declares the
// request's host and path, and the value that the protocol's key takes. The
// value is of the type that the protocol's add decodes, and it marshals without
// an error.
func (r httpRequest) noOperation(what string, key protocolKey, value any) noOperationError {
	draft := Operation{Name: draftName, URL: urlPattern{Host: HostPattern{r.url.HTTPHost()}, Path: literalPath(r.path)}, protocol: key}
	_ = draft.pattern.Encode(value)
	return noOperationError{what, draft}
}

// The name of a drafted operation, which the user replaces.
const draftName approval.OperationName = "TODO"

// Returns the text as one of the valid values. Errors when it is none of them,
// naming the valid values in sorted order.
func oneOf[T ~string](what string, text []byte, valid []T) (T, error) {
	if !slices.Contains(valid, T(text)) {
		return "", fmt.Errorf("unknown %s %q: must be one of %v", what, text, slices.Sorted(slices.Values(valid)))
	}
	return T(text), nil
}
