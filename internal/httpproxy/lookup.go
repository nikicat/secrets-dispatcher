package httpproxy

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/nikicat/secrets-dispatcher/internal/approval"
)

// Names one of an API's lookups, such as repository.
type LookupName string

// Turns an id into a name, e.g. a repo's node id into owner/repo (ADR 0021).
// Templates call {{lookup "repository" .input.repositoryId}}.
type LookupConfig struct {
	// The arguments that a call passes, in order.
	Params  []approval.ParamName `yaml:"params"`
	Request LookupRequest        `yaml:"request"`
	// The template that formats the JSON answer into the text that the call
	// returns.
	Format textTemplate `yaml:"format"`
}

// Config of the request a lookup sends upstream. Parameter values go only into
// whole path segments, query values or GraphQL variables, so a client cannot
// turn the request into another operation.
type LookupRequest struct {
	// Optional when the API has one host.
	Host   HostPattern         `yaml:"host,omitempty"`
	Method approval.HTTPMethod `yaml:"method,omitempty"`
	Path   PathTemplate        `yaml:"path,omitempty"`
	// The parameters that go in the query, each under its own name.
	Query []approval.ParamName `yaml:"query,omitempty"`
	// A GraphQL document, POSTed with the parameters as its variables. It takes
	// the place of method and query, and its path is /graphql unless set.
	GraphQL string `yaml:"graphql,omitempty"`
}

// How long a lookup may take before the approval goes on without it.
const lookupTimeout = 2 * time.Second

// How long a lookup's answer is reused.
const lookupTTL = 10 * time.Minute

// A lookup checked against its API: the host it goes to, and how it
// authenticates.
type lookup struct {
	LookupConfig
	host approval.HTTPHost
	auth AuthScheme
}

// Returns the API's lookups, resolved. Errors when a lookup's request is
// malformed, uses a parameter that it does not declare or leaves one unused,
// goes to a basic route, or runs anything but exactly one of the API's
// operations.
func (c APIConfig) resolveLookups() (map[LookupName]lookup, error) {
	if len(c.Lookups) == 0 {
		return nil, nil
	}
	protocols, err := protocolsOf(c.Operations)
	if err != nil {
		return nil, err
	}
	lookups := map[LookupName]lookup{}
	for name, cfg := range c.Lookups {
		l, err := cfg.resolve(c, protocols)
		if err != nil {
			return nil, fmt.Errorf("lookups.%s: %w", name, err)
		}
		lookups[name] = l
	}
	return lookups, nil
}

// Returns the lookup checked against the API, whose operations are in protocols.
func (c LookupConfig) resolve(api APIConfig, protocols protocolSet) (lookup, error) {
	l := lookup{LookupConfig: c, host: c.Request.Host.HTTPHost}
	switch {
	case c.Format.IsZero():
		return l, errors.New("no format")
	case l.host.IsZero() && len(api.Hosts) != 1:
		return l, errors.New("no host, and the API has several")
	case !c.Request.Host.in(api.Hosts):
		return l, fmt.Errorf("host %s is not one of the API's hosts", l.host)
	}
	if l.host.IsZero() {
		l.host = api.Hosts[0]
	}
	if err := c.Request.check(c.Params); err != nil {
		return l, err
	}
	sample := make([]string, len(c.Params))
	for i := range sample {
		sample[i] = "x"
	}
	req, path, err := l.request(sample)
	if err != nil {
		return l, err
	}
	route, ok := api.route(l.host, path)
	switch {
	case !ok:
		return l, errors.New("no route matches its request")
	case route.Auth == Basic:
		return l, errors.New("its route is basic, whose user name a lookup does not have")
	}
	l.auth = route.Auth
	r, err := newHTTPRequest(req, path)
	if err != nil {
		return l, err
	}
	invs, err := protocols.invocations(r)
	switch {
	case err != nil:
		return l, err
	case len(invs) != 1:
		return l, fmt.Errorf("its request runs %d operations, not one", len(invs))
	}
	return l, nil
}

// Errors when the request is neither a GraphQL document nor a method and a
// path, or when it uses a parameter that params lacks or leaves one of params
// unused.
func (r LookupRequest) check(params []approval.ParamName) error {
	plain := r.Method != "" || r.Query != nil
	if (r.GraphQL != "") == plain {
		return errors.New("the request needs either graphql, or a method and a path")
	}
	if r.GraphQL != "" {
		if len(r.Path.params()) > 0 {
			return errors.New("a GraphQL lookup's path takes no parameters")
		}
		return nil
	}
	if r.Method == "" || r.Path.IsZero() {
		return errors.New("the request needs a method and a path")
	}
	used := append(r.Path.params(), r.Query...)
	for _, u := range used {
		if !slices.Contains(params, u) {
			return fmt.Errorf("the request uses %s, which params lacks", u)
		}
	}
	for _, p := range params {
		if !slices.Contains(used, p) {
			return fmt.Errorf("the request leaves %s unused", p)
		}
	}
	return nil
}

// Returns the lookup's HTTP request for the arguments, with no Authorization,
// and its path. Errors when the arguments do not match the params, or when a
// path parameter's value is empty, . or .., which a server may resolve.
func (l lookup) request(args []string) (*http.Request, requestPath, error) {
	if len(args) != len(l.Params) {
		return nil, nil, fmt.Errorf("%d arguments for %d params", len(args), len(l.Params))
	}
	values := map[approval.ParamName]string{}
	for i, p := range l.Params {
		values[p] = args[i]
	}
	r := l.Request
	template, method, contentType := r.Path, r.Method, ""
	var body []byte
	if r.GraphQL != "" {
		var err error
		if body, err = json.Marshal(map[string]any{"query": r.GraphQL, "variables": values}); err != nil {
			return nil, nil, err
		}
		method, contentType = http.MethodPost, "application/json"
		if template.IsZero() {
			template = literalPath(requestPath{strings.TrimPrefix(graphQLPath, "/")})
		}
	}
	for _, name := range template.params() {
		if v := values[name]; v == "" || v == "." || v == ".." {
			return nil, nil, fmt.Errorf("%s is %q, which cannot be a path segment", name, v)
		}
	}
	path := template.fill(values)
	query := url.Values{}
	for _, name := range r.Query {
		query.Set(string(name), values[name])
	}
	u := &url.URL{Scheme: "https", Host: l.host.String(), Path: "/" + strings.Join(path, "/"), RawPath: path.escaped(), RawQuery: query.Encode()}
	req, err := http.NewRequest(string(method), u.String(), bytes.NewReader(body))
	if err != nil {
		return nil, nil, err
	}
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	return req, path, nil
}

// A lookup, named by its API and its name, and the arguments it is called with.
type lookupKey struct {
	api  approval.HTTPAPIName
	name LookupName
	// The arguments as a JSON array, so that no two lists share it.
	args string
}

func newLookupKey(api approval.HTTPAPIName, name LookupName, args []string) lookupKey {
	data, _ := json.Marshal(args) // a []string always marshals
	return lookupKey{api, name, string(data)}
}

// The text that a lookup's format makes of an upstream answer, such as
// alice/app for a repo's node id. Templates get it as a plain string, so that
// they can pipe it into cut and oneLine.
type lookupResult string

// An API's lookups, sent through a remote's handler. A lookup that fails
// returns its arguments joined by spaces and logs why. A lookup with an empty
// argument, from a field the request leaves out, is not sent.
type apiLookups struct {
	h   remoteHandler
	api *API
}

var _ lookuper = apiLookups{}

func (l apiLookups) lookup(name LookupName, args ...string) (string, error) {
	if slices.Contains(args, "") {
		return strings.Join(args, " "), nil
	}
	key := newLookupKey(l.api.Name, name, args)
	if text, ok := l.h.lookupResults.Get(key); ok {
		return string(text), nil
	}
	text, err := l.send(name, args)
	if err != nil {
		slog.Warn("a lookup failed; the approval shows its arguments", "api", l.api.Name, "lookup", name, "error", err)
		return strings.Join(args, " "), nil
	}
	l.h.lookupResults.Put(key, text, time.Now().Add(lookupTTL))
	return string(text), nil
}

// Sends the lookup upstream with the API's secret, and returns the text its
// format makes of the answer. Errors when the API has no such lookup, the
// arguments do not fit its request, the answer is not a 2xx JSON object, or
// the format fails on it.
func (l apiLookups) send(name LookupName, args []string) (lookupResult, error) {
	lk, ok := l.api.lookups[name]
	if !ok {
		return "", fmt.Errorf("no lookup %q", name)
	}
	req, _, err := lk.request(args)
	if err != nil {
		return "", err
	}
	ctx, cancel := context.WithTimeout(context.Background(), lookupTimeout)
	defer cancel()
	req = req.WithContext(ctx)
	if lk.auth != NoAuth {
		secret, err := l.h.backend.Read(ctx, l.api.secretAttributes())
		if err != nil {
			return "", fmt.Errorf("reading the upstream secret: %w", err)
		}
		req.Header.Set("Authorization", authorization{scheme: lk.auth}.with(string(secret)))
	}
	rec := l.h.logger.HTTP(req, nil)
	resp, err := l.h.transport.RoundTrip(req)
	if err != nil {
		rec.Failed(err)
		return "", err
	}
	defer resp.Body.Close()
	rec.Forwarded(resp.StatusCode)
	if resp.StatusCode/100 != 2 {
		return "", fmt.Errorf("upstream answered %s", resp.Status)
	}
	var answer templateValues
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&answer); err != nil {
		return "", fmt.Errorf("the answer is no JSON object: %w", err)
	}
	text, err := lk.Format.render(answer, noLookups{})
	return lookupResult(text), err
}
