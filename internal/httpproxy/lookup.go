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

	"github.com/vektah/gqlparser/v2/ast"
	"github.com/vektah/gqlparser/v2/parser"

	"github.com/nikicat/secrets-dispatcher/internal/approval"
	"github.com/nikicat/secrets-dispatcher/internal/texttmpl"
)

// Names one of an API's lookups, such as repository.
type LookupName = texttmpl.LookupName

// Turns an id into a name, e.g. a repo's node id into owner/repo (ADR 0021).
// Templates call {{lookup "repository" .input.repositoryId}}.
type LookupConfig struct {
	// The arguments that a call passes, in order.
	Params  []approval.ParamName `yaml:"params"`
	Request LookupRequest        `yaml:"request"`
	// The template that formats the JSON answer into the text that the call
	// returns.
	Format texttmpl.Template `yaml:"format"`
}

// Config of the request a lookup sends upstream. Parameter values go only into
// whole path segments, query values or GraphQL variables (ADR 0021).
type LookupRequest struct {
	// Optional when the API has one host.
	Host  HostPattern
	shape lookupShape
}

func (r LookupRequest) MarshalYAML() (any, error) {
	if r.shape == nil {
		return lookupRequestWire{Host: r.Host}, nil
	}
	return r.shape.wire(r.Host), nil
}

// Errors when the request names neither method nor graphql, or names both,
// when a GraphQL request names query, when a plain request has no path, or
// when a value, such as the GraphQL document, does not decode.
func (r *LookupRequest) UnmarshalYAML(unmarshal func(any) error) error {
	var w lookupRequestWire
	if err := unmarshal(&w); err != nil {
		return err
	}
	build, err := oneVariant(w.variantKeys()...)
	if err != nil {
		return err
	}
	shape, err := build()
	if err != nil {
		return err
	}
	*r = LookupRequest{w.Host, shape}
	return nil
}

// A lookup's request as the config spells it. A GraphQL request's path is
// /graphql unless set.
type lookupRequestWire struct {
	urlPattern `yaml:",inline"`
	Method     *approval.HTTPMethod `yaml:"method,omitempty"`
	// The parameters that go in the query, each under its own name.
	Query   []approval.ParamName `yaml:"query,omitempty"`
	GraphQL *lookupQuery         `yaml:"graphql,omitempty"`
}

// Returns the keys that name a variant, each with what builds its shape.
func (w lookupRequestWire) variantKeys() []variantKey[func() (lookupShape, error)] {
	return []variantKey[func() (lookupShape, error)]{
		{"graphql", w.GraphQL != nil, w.graphQLShape},
		{"method", w.Method != nil, w.plainShape},
	}
}

// Errors when the request names query.
func (w lookupRequestWire) graphQLShape() (lookupShape, error) {
	if len(w.Query) > 0 {
		return nil, errors.New("a GraphQL request takes no query")
	}
	return graphQLLookup{w.Path, *w.GraphQL}, nil
}

// Errors when the request has no path.
func (w lookupRequestWire) plainShape() (lookupShape, error) {
	if w.Path.IsZero() {
		return nil, errors.New("the request needs a path")
	}
	return plainLookup{*w.Method, w.Path, w.Query}, nil
}

// A lookup's request before its arguments go in, GraphQL or plain.
type lookupShape interface {
	// Errors when the request cannot carry params' values.
	check(params []approval.ParamName) error
	// Returns what the request sends for the parameters.
	message(params approval.Params) lookupMessage
	// Returns the request as the config spells it, with the host.
	wire(host HostPattern) lookupRequestWire
}

// What a lookup sends upstream, before its path is filled.
type lookupMessage struct {
	method approval.HTTPMethod
	path   PathTemplate
	query  url.Values
	// A JSON body, or nil for none.
	body json.RawMessage
}

// A GraphQL document, POSTed with the parameters as its variables.
type graphQLLookup struct {
	path     PathTemplate
	document lookupQuery
}

// Errors when the path has parameters, since GraphQL variables carry every
// value, or when the document's variables and params differ.
func (g graphQLLookup) check(params []approval.ParamName) error {
	if len(g.path.params()) > 0 {
		return errors.New("a GraphQL lookup's path takes no parameters")
	}
	return checkUses(g.document.variables, params)
}

func (g graphQLLookup) message(params approval.Params) lookupMessage {
	variables := map[string]any{}
	for _, name := range g.document.variables {
		variables[string(name)] = paramValue(params, name)
	}
	body, _ := json.Marshal(graphQLBody{query: g.document.text, variables: variables}) // strings always marshal
	path := g.path
	if path.IsZero() {
		path = literalPath(graphQLPath)
	}
	return lookupMessage{http.MethodPost, path, nil, body}
}

func (g graphQLLookup) wire(host HostPattern) lookupRequestWire {
	return lookupRequestWire{urlPattern: urlPattern{host, g.path}, GraphQL: &g.document}
}

// A lookup's GraphQL document. It holds one query, since a lookup sends no
// operation name and goes upstream before the approval, so it may only read
// (ADR 0021).
type lookupQuery struct {
	text string
	// The names of the variables that the query declares.
	variables []approval.ParamName
}

// Errors when the text does not parse, holds other than one operation, or
// holds no query.
func (q *lookupQuery) UnmarshalText(text []byte) error {
	doc, err := parser.ParseQuery(&ast.Source{Input: string(text)})
	if err != nil {
		return err
	}
	if len(doc.Operations) != 1 {
		return fmt.Errorf("the document holds %d operations, not one", len(doc.Operations))
	}
	op := doc.Operations[0]
	if op.Operation != ast.Query {
		return fmt.Errorf("a lookup only reads, and the document is a %s", op.Operation)
	}
	*q = lookupQuery{text: string(text)}
	for _, def := range op.VariableDefinitions {
		q.variables = append(q.variables, approval.ParamName(def.Variable))
	}
	return nil
}

func (q lookupQuery) MarshalText() ([]byte, error) { return []byte(q.text), nil }

// A method and a path, with parameters in the path and the query.
type plainLookup struct {
	method approval.HTTPMethod
	path   PathTemplate
	query  []approval.ParamName
}

func (p plainLookup) check(params []approval.ParamName) error {
	return checkUses(append(p.path.params(), p.query...), params)
}

// Errors when the request uses a parameter that params lacks, or leaves one of
// params unused.
func checkUses(used, params []approval.ParamName) error {
	for _, u := range used {
		if !slices.Contains(params, u) {
			return fmt.Errorf("the request uses %s, which params lacks", u)
		}
	}
	for _, param := range params {
		if !slices.Contains(used, param) {
			return fmt.Errorf("the request leaves %s unused", param)
		}
	}
	return nil
}

func (p plainLookup) message(params approval.Params) lookupMessage {
	query := url.Values{}
	for _, name := range p.query {
		query[string(name)] = params.Values(name)
	}
	return lookupMessage{p.method, p.path, query, nil}
}

func (p plainLookup) wire(host HostPattern) lookupRequestWire {
	return lookupRequestWire{urlPattern: urlPattern{host, p.path}, Method: &p.method, Query: p.query}
}

// How long a lookup may take before the approval goes on without it.
const lookupTimeout = 2 * time.Second

// The most of a lookup's answer that is read.
const maxAnswerSize = 1 << 20

// How long a lookup's answer is reused.
const lookupTTL = 10 * time.Minute

// A LookupConfig checked against its API when the API loads.
type lookup struct {
	LookupConfig
	host approval.HTTPHost
	auth AuthScheme
}

type lookupSet map[LookupName]lookup

// Errors when the set has no lookup of the name.
func (s lookupSet) get(name LookupName) (lookup, error) {
	l, ok := s[name]
	if !ok {
		return lookup{}, fmt.Errorf("no lookup %q", name)
	}
	return l, nil
}

// Errors as lookupSet.get does, or when the call passes another number of
// arguments than that lookup's params.
func (s lookupSet) checkCall(c texttmpl.LookupCall) error {
	l, err := s.get(c.Name)
	if err != nil {
		return err
	}
	if c.ArgCount != len(l.Params) {
		return fmt.Errorf("lookup %q takes %d arguments, and gets %d", c.Name, len(l.Params), c.ArgCount)
	}
	return nil
}

// Returns the API's lookups, resolved. Errors when a lookup's request does not
// fit the API's routes and operations (ADR 0021). The operations match that
// request as the API's aliases read it (ADR 0019).
func (c APIConfig) resolveLookups(protocols protocolSet) (lookupSet, error) {
	if len(c.Lookups) == 0 {
		return nil, nil
	}
	lookups := lookupSet{}
	for name, cfg := range c.Lookups {
		l, err := cfg.resolve(c, protocols)
		if err != nil {
			return nil, fmt.Errorf("lookups.%s: %w", name, err)
		}
		lookups[name] = l
	}
	return lookups, nil
}

// Returns the lookup checked against the API.
func (c LookupConfig) resolve(api APIConfig, protocols protocolSet) (lookup, error) {
	l := lookup{LookupConfig: c}
	switch {
	case c.Format.IsZero():
		return l, errors.New("no format")
	case c.Format.CallsLookup():
		return l, errors.New("its format calls lookup")
	}
	host, err := api.host(c.Request.Host)
	if err != nil {
		return l, err
	}
	l.host = host
	if c.Request.shape == nil {
		return l, errors.New("no request")
	}
	if err := c.Request.shape.check(c.Params); err != nil {
		return l, err
	}
	req, path, err := l.sampleRequest()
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
	if r, err = api.Aliases.read(r, Alias.sample); err != nil {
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

// The value of every parameter in the requests that the checks at load match.
const sampleArg = "x"

// Returns the lookup's request with every argument sampleArg.
func (l lookup) sampleRequest() (*http.Request, requestPath, error) {
	return l.request(slices.Repeat(lookupArgs{sampleArg}, len(l.Params)))
}

// Returns the lookup's HTTP request for the arguments, with no Authorization,
// and its path. Errors when the arguments do not match the params, or when the
// path cannot be filled.
func (l lookup) request(args lookupArgs) (*http.Request, requestPath, error) {
	params, err := args.params(l.Params)
	if err != nil {
		return nil, nil, err
	}
	msg := l.Request.shape.message(params)
	path, err := msg.path.fill(params)
	if err != nil {
		return nil, nil, err
	}
	u := path.url()
	u.Scheme, u.Host, u.RawQuery = apiScheme, l.host.String(), msg.query.Encode()
	req, err := http.NewRequest(string(msg.method), u.String(), bytes.NewReader(msg.body))
	if err != nil {
		return nil, nil, err
	}
	if msg.body != nil {
		req.Header.Set("Content-Type", jsonMediaType)
	}
	return req, path, nil
}

// The arguments that a lookup is called with, in the order of its params.
type lookupArgs []string

// Returns the values of the named parameters, in the names' order. A parameter
// that params lacks gets "".
func argsOf(params approval.Params, names []approval.ParamName) lookupArgs {
	args := make(lookupArgs, len(names))
	for i, name := range names {
		args[i] = paramValue(params, name)
	}
	return args
}

// Returns the arguments as the parameters' values. Errors when their count
// differs from the params'.
func (a lookupArgs) params(names []approval.ParamName) (approval.Params, error) {
	if len(a) != len(names) {
		return nil, fmt.Errorf("%d arguments for %d params", len(a), len(names))
	}
	params := make(approval.Params, len(names))
	for i, name := range names {
		params[i] = approval.Param{Name: name, Values: []string{a[i]}}
	}
	return params, nil
}

// Returns the arguments joined by spaces.
func (a lookupArgs) fallback() string { return strings.Join(a, " ") }

// Reports whether no argument is empty.
func (a lookupArgs) complete() bool { return !slices.Contains(a, "") }

// Returns the arguments as a JSON array, so that two different argument lists
// never make the same key.
func (a lookupArgs) key() string {
	data, _ := json.Marshal(a) // a []string always marshals
	return string(data)
}

// A lookup, named by its API and its name, and the arguments it is called with.
type lookupKey struct {
	api  approval.HTTPAPIName
	name LookupName
	// The arguments' key.
	args string
}

// The text that a lookup's format makes of an upstream answer, such as
// alice/app for a repo's node id. Templates get it as a plain string, so that
// they can pipe it into cut and oneLine.
type lookupResult string

// An API's lookups.
type lookuper interface {
	texttmpl.Lookuper
	// Returns the text that the named lookup makes for the arguments. Errors
	// when the lookup fails.
	result(name LookupName, args lookupArgs) (lookupResult, error)
}

// An API's lookups, sent through a client's handler. A lookup that fails
// returns its arguments joined by spaces and logs why (ADR 0021). A lookup with
// an empty argument, from a field the request leaves out, is not sent.
type apiLookups struct {
	h   clientHandler
	api *API
}

var _ lookuper = apiLookups{}

func (l apiLookups) Lookup(name LookupName, values ...string) (string, error) {
	args := lookupArgs(values)
	if !args.complete() {
		return args.fallback(), nil
	}
	text, err := l.result(name, args)
	if err != nil {
		slog.Warn("a lookup failed; the approval shows its arguments", "api", l.api.Name, "lookup", name, "error", err)
		return args.fallback(), nil
	}
	return string(text), nil
}

// Reuses each answer for lookupTTL (ADR 0021).
func (l apiLookups) result(name LookupName, args lookupArgs) (lookupResult, error) {
	return l.h.lookupResults.GetOrCompute(lookupKey{l.api.Name, name, args.key()}, lookupTTL, func() (lookupResult, error) {
		return l.send(name, args)
	})
}

// Sends the lookup upstream with the API's secret, and returns the text its
// format makes of the answer.
func (l apiLookups) send(name LookupName, args lookupArgs) (lookupResult, error) {
	lk, err := l.api.lookups.get(name)
	if err != nil {
		return "", err
	}
	req, _, err := lk.request(args)
	if err != nil {
		return "", err
	}
	ctx, cancel := context.WithTimeout(context.Background(), lookupTimeout)
	defer cancel()
	req = req.WithContext(ctx)
	if err := l.h.authorize(req, l.api, authorization{scheme: lk.auth}); err != nil {
		return "", err
	}
	rec := l.h.logger.HTTP(req, nil)
	resp, err := l.h.transport.RoundTrip(req)
	if err != nil {
		rec.Failed(err)
		return "", err
	}
	defer resp.Body.Close()
	rec.Forwarded(resp.StatusCode)
	answer, err := readAnswer(resp)
	if err != nil {
		return "", err
	}
	text, err := lk.Format.Render(answer, texttmpl.NoLookups{})
	return lookupResult(text), err
}

// Returns the values of a lookup's answer. Errors when the status is not 2xx
// or the body is no JSON object.
func readAnswer(resp *http.Response) (texttmpl.Values, error) {
	if resp.StatusCode/100 != 2 {
		return nil, fmt.Errorf("upstream answered %s", resp.Status)
	}
	var answer texttmpl.Values
	if err := json.NewDecoder(io.LimitReader(resp.Body, maxAnswerSize)).Decode(&answer); err != nil {
		return nil, fmt.Errorf("the answer is no JSON object: %w", err)
	}
	return answer, nil
}
