// Package httpproxy is the HTTP proxy of ADR 0014 and ADR 0022. Each client
// authenticates to it with its own secret, and the requests that the
// user or a rule lets through go upstream with the upstream secret instead.
package httpproxy

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"slices"
	"strings"

	"github.com/elazarl/goproxy"
	"gopkg.in/yaml.v3"

	"github.com/nikicat/secrets-dispatcher/internal/approval"
	"github.com/nikicat/secrets-dispatcher/internal/dbus"
	"github.com/nikicat/secrets-dispatcher/internal/expiring"
	"github.com/nikicat/secrets-dispatcher/internal/logging"
	"github.com/nikicat/secrets-dispatcher/internal/strs"
	"github.com/nikicat/secrets-dispatcher/internal/texttmpl"
)

// How a route's requests authenticate (ADR 0014). The client sends its client
// secret in this Authorization scheme, and the proxy sends the upstream secret
// in the same scheme.
type AuthScheme string

const (
	// The route takes no secret. Its requests still need approval, and they go
	// upstream as they came (ADR 0014).
	NoAuth AuthScheme = "none"
	Bearer AuthScheme = "bearer"
	// GitHub's alternative to Bearer.
	Token AuthScheme = "token"
	// The secret is the password, as git sends a token.
	Basic AuthScheme = "basic"
)

var authSchemes = []AuthScheme{NoAuth, Bearer, Token, Basic}

// Errors when the text names no auth scheme.
func (a *AuthScheme) UnmarshalText(text []byte) (err error) {
	*a, err = oneOf("auth", text, authSchemes)
	return err
}

// The host a request must have. The zero pattern matches every host of the API.
type HostPattern struct{ approval.HTTPHost }

// Checks whether a request to the host matches.
func (p HostPattern) admits(host approval.HTTPHost) bool {
	return p.IsZero() || p.HTTPHost == host
}

// Errors when the pattern names a host that is not among the API's hosts.
func (p HostPattern) checkIn(hosts []approval.HTTPHost) error {
	if p.IsZero() || slices.Contains(hosts, p.HTTPHost) {
		return nil
	}
	return fmt.Errorf("host %s is not one of the API's hosts", p.HTTPHost)
}

// A set of requests to an API that authenticate the same way (ADR 0014).
type Route struct {
	Host HostPattern `yaml:"host,omitempty"`
	// An escaped slash stays inside its segment (ADR 0014). The zero glob
	// matches every path.
	Path approval.Glob `yaml:"path,omitempty"`
	Auth AuthScheme    `yaml:"auth"`
}

func (r Route) matches(host approval.HTTPHost, path requestPath) bool {
	return r.Host.admits(host) && r.Path.Admits(path.String())
}

// An API as the config declares it. An API is declared, not coded (ADR 0014).
type APIConfig struct {
	Name  approval.HTTPAPIName `yaml:"name"`
	Hosts []approval.HTTPHost  `yaml:"hosts"`
	// The first route that matches a request decides it (ADR 0014). A request
	// that none matches is refused.
	Routes []Route `yaml:"routes"`
	// The attributes of the backend item that holds the upstream secret, when
	// it is not the dispatcher's own item for the API, such as the item that
	// gh keeps.
	Secret     dbus.Attributes `yaml:"secret,omitempty"`
	Operations []Operation     `yaml:"operations,omitempty"`
	// The requests that the operations' templates may call (ADR 0021).
	Lookups map[LookupName]LookupConfig `yaml:"lookups,omitempty"`
	// Read before the operations match a request (ADR 0019).
	Aliases Aliases `yaml:"aliases,omitempty"`
}

// Errors when a field is missing, when a route or an operation names a host
// the API does not list, when two operations share a name, or as resolve,
// Operation.checkLookups and Aliases.checkLookups do. Each field's type checks
// its own value when the config is read.
func (c APIConfig) Validate() error {
	switch {
	case c.Name == "":
		return fmt.Errorf("no name")
	case len(c.Hosts) == 0 || slices.ContainsFunc(c.Hosts, approval.HTTPHost.IsZero):
		return fmt.Errorf("%s: no hosts, or an empty one", c.Name)
	case len(c.Routes) == 0:
		return fmt.Errorf("%s: no routes", c.Name)
	}
	for i, r := range c.Routes {
		if r.Auth == "" {
			return fmt.Errorf("%s: routes[%d]: no auth", c.Name, i)
		}
		if err := r.Host.checkIn(c.Hosts); err != nil {
			return fmt.Errorf("%s: routes[%d]: %w", c.Name, i, err)
		}
	}
	if i := strs.FirstRepeat(c.Operations, func(o Operation) OperationName { return o.Name }); i >= 0 {
		return fmt.Errorf("%s: operations[%d]: duplicate name %q", c.Name, i, c.Operations[i].Name)
	}
	resolved, err := c.resolve()
	if err != nil {
		return fmt.Errorf("%s: %w", c.Name, err)
	}
	for i, o := range c.Operations {
		if err := errors.Join(o.validate(c.Hosts), o.checkLookups(resolved.lookups)); err != nil {
			return fmt.Errorf("%s: operations[%d]: %w", c.Name, i, err)
		}
	}
	if err := c.Aliases.checkLookups(resolved.lookups); err != nil {
		return fmt.Errorf("%s: %w", c.Name, err)
	}
	return nil
}

type resolvedAPI struct {
	protocols protocolSet
	lookups   lookupSet
}

// Errors as Aliases.validate and resolveLookups do.
func (c APIConfig) resolve() (resolvedAPI, error) {
	ops := make([]servedOperation, len(c.Operations))
	for i, o := range c.Operations {
		ops[i] = o.withDefaults(c.Name)
	}
	if err := c.Aliases.validate(c.Hosts); err != nil {
		return resolvedAPI{}, err
	}
	protocols := protocolsOf(ops)
	lookups, err := c.resolveLookups(protocols)
	if err != nil {
		return resolvedAPI{}, err
	}
	return resolvedAPI{protocols, lookups}, nil
}

// Returns the API's host that the pattern names, or its only host for the
// zero pattern. Errors when the pattern is zero and the API has several hosts,
// or when it names a host the API does not list.
func (c APIConfig) host(p HostPattern) (approval.HTTPHost, error) {
	switch {
	case p.IsZero() && len(c.Hosts) != 1:
		return p.HTTPHost, errors.New("no host, and the API has several")
	case p.IsZero():
		return c.Hosts[0], nil
	}
	return p.HTTPHost, p.checkIn(c.Hosts)
}

// Returns the route that decides a request to the host and path, or false.
func (c APIConfig) route(host approval.HTTPHost, path requestPath) (Route, bool) {
	i := slices.IndexFunc(c.Routes, func(r Route) bool { return r.matches(host, path) })
	if i < 0 {
		return Route{}, false
	}
	return c.Routes[i], true
}

// Returns the attributes of the backend item that holds the upstream secret.
func (c APIConfig) secretAttributes() dbus.Attributes {
	if c.Secret != nil {
		return c.Secret
	}
	return upstreamAttributes(c.Name)
}

type APIConfigs []APIConfig

// Errors when an API fails APIConfig.Validate, when two APIs share a name, or when a
// host belongs to two APIs. A name picks the API's CA and backend items, and a
// host picks the CA that its certificates come from, so both must be unique
// (ADR 0014). at is the index of the failing API.
func (apis APIConfigs) Validate() (at int, err error) {
	for i, a := range apis {
		if err := a.Validate(); err != nil {
			return i, err
		}
	}
	if i := strs.FirstRepeat(apis, func(a APIConfig) approval.HTTPAPIName { return a.Name }); i >= 0 {
		return i, fmt.Errorf("duplicate name %q", apis[i].Name)
	}
	owner := map[approval.HTTPHost]approval.HTTPAPIName{}
	for i, a := range apis {
		for _, h := range a.Hosts {
			if other, ok := owner[h]; ok {
				return i, fmt.Errorf("host %s belongs to %s already", h, other)
			}
			owner[h] = a.Name
		}
	}
	return 0, nil
}

type API struct {
	APIConfig
	// The API's own CA. It signs only for Hosts (ADR 0014).
	CA tls.Certificate
	resolvedAPI
}

type Config struct {
	Backend Keeper
	Manager *approval.Manager
	APIs    APIConfigs
	// The roots that upstream servers' certificates are checked against. Nil
	// means the system's.
	RootCAs *x509.CertPool
}

// The HTTP credential proxy (ADR 0014). Every client shares it, and Handler
// gives each its own handler.
type Proxy struct {
	backend   Keeper
	manager   *approval.Manager
	apis      apis
	byHost    map[approval.HTTPHost]*API
	transport *http.Transport
	caCerts   http.Handler
	// Every client shares these answers (ADR 0021).
	lookupResults expiring.Map[lookupKey, lookupResult]
}

// Returns the proxy for the APIs in cfg. An API whose stored CA is missing,
// broken or unfit for its hosts gets a new one, which each remote must trust
// anew (ADR 0014). Expects APIs that pass APIConfigs.Validate, as the config
// checks when it loads.
func New(ctx context.Context, cfg Config) (*Proxy, error) {
	p := &Proxy{
		backend: cfg.Backend,
		manager: cfg.Manager,
		// goproxy's default transport skips certificate checks and reads the
		// environment's proxy settings.
		transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: cfg.RootCAs}, ForceAttemptHTTP2: true},
	}
	var err error
	if p.apis, err = p.loadAPIs(ctx, cfg.APIs); err != nil {
		return nil, err
	}
	p.byHost = p.apis.byHost()
	p.caCerts = p.apis.caCertificates()
	return p, nil
}

// The proxy as one client's listener serves it. The listener names the
// client, so every request is filed under it (ADR 0014, ADR 0022).
type clientHandler struct {
	*Proxy
	client  approval.ProxyClientName
	logger  *logging.Logger
	secrets ClientSecrets
}

// Returns the handler for one client's proxy listener (ADR 0014, ADR 0022).
// Errors as clientSecrets does.
func (p *Proxy) Handler(ctx context.Context, client approval.ProxyClientName) (http.Handler, error) {
	secrets, err := p.clientSecrets(ctx, client)
	if err != nil {
		return nil, err
	}
	h := clientHandler{Proxy: p, client: client, logger: logging.New(approval.ClientName(client)), secrets: secrets}
	server := goproxy.NewProxyHttpServer()
	server.Tr = p.transport
	server.OnRequest().HandleConnectFunc(func(host string, _ *goproxy.ProxyCtx) (*goproxy.ConnectAction, string) {
		if a := p.api(host); a != nil {
			return &goproxy.ConnectAction{Action: goproxy.ConnectMitm, TLSConfig: goproxy.TLSConfigFromCA(&a.CA)}, host
		}
		return goproxy.OkConnect, host
	})
	server.OnRequest().DoFunc(h.onRequest)
	server.NonproxyHandler = p.caCerts
	return server, nil
}

type apis []API

// Returns a handler that serves each API's CA certificate at caPath
// (ADR 0014), and all of them at caBundlePath (ADR 0022).
func (apis apis) caCertificates() http.Handler {
	mux := http.NewServeMux()
	var all []byte
	for _, a := range apis {
		cert := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: a.CA.Leaf.Raw})
		all = append(all, cert...)
		mux.Handle("GET "+caPath(a.Name), pemHandler(cert))
	}
	mux.Handle("GET "+caBundlePath, pemHandler(all))
	return mux
}

func pemHandler(body []byte) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", pemType)
		if _, err := w.Write(body); err != nil {
			slog.Warn("the proxy could not send a CA certificate", "path", r.URL.Path, "error", err)
		}
	})
}

// The path at which the proxy serves every API's CA certificate at once
// (ADR 0022).
const caBundlePath = "/ca.pem"

// Returns the path at which the proxy serves the API's CA certificate.
func caPath(api approval.HTTPAPIName) string { return "/ca/" + string(api) + ".pem" }

// Returns a map from each host to the API it belongs to.
func (apis apis) byHost() map[approval.HTTPHost]*API {
	byHost := map[approval.HTTPHost]*API{}
	for i := range apis {
		for _, h := range apis[i].Hosts {
			byHost[h] = &apis[i]
		}
	}
	return byHost
}

// Returns the API that the host, which may carry a port, belongs to, or nil.
func (p *Proxy) api(hostport string) *API {
	return p.byHost[approval.HTTPURL{Host: hostport}.HTTPHost()]
}

// Answers a refused request with its refusal, and has goproxy send any other
// one upstream through roundTrip. Records the refusal.
func (h clientHandler) onRequest(req *http.Request, ctx *goproxy.ProxyCtx) (*http.Request, *http.Response) {
	upstream, ids, r := h.forward(req)
	rec := h.logger.HTTP(req, ids)
	if r != nil {
		rec.Refused(r.status, r.reason)
		return req, r.response(req)
	}
	ctx.RoundTripper = goproxy.RoundTripperFunc(func(req *http.Request, ctx *goproxy.ProxyCtx) (*http.Response, error) {
		return roundTrip(req, ctx, rec)
	})
	return upstream, nil
}

// Sends the request upstream as goproxy does, and records the response's status
// or the error in rec.
func roundTrip(req *http.Request, ctx *goproxy.ProxyCtx, rec *logging.HTTPRecord) (*http.Response, error) {
	resp, err := ctx.Proxy.Tr.RoundTrip(req)
	if err != nil {
		rec.Failed(err)
		return nil, err
	}
	rec.Forwarded(resp.StatusCode)
	return resp, nil
}

// The only scheme that an API's hosts take.
const apiScheme = "https"

// Asks for approval of the operations that an HTTP request to an API's host
// runs (ADR 0019). Returns the HTTP request to send upstream. On a route with
// auth, that is a copy that carries the upstream secret. A request to a host
// that no API lists goes on as it came (ADR 0014). Returns the refusal instead
// when the request may not go upstream. Returns the IDs of the approval requests
// that it made either way.
func (h clientHandler) forward(req *http.Request) (*http.Request, []approval.RequestID, *refusal) {
	host := approval.HTTPURL{URL: *req.URL}.HTTPHost()
	api := h.byHost[host]
	if api == nil {
		return req, nil, nil
	}
	if req.URL.Scheme != apiScheme {
		return nil, nil, &refusal{status: http.StatusForbidden, reason: "an API's host takes only HTTPS"}
	}
	path, err := parseRequestPath(req.URL)
	if err != nil {
		return nil, nil, &refusal{status: http.StatusBadRequest, reason: err.Error()}
	}
	route, ok := api.route(host, path)
	if !ok {
		return nil, nil, &refusal{status: http.StatusForbidden, reason: "no route of " + string(api.Name) + " matches the request"}
	}
	auth := authorization{scheme: route.Auth}
	if route.Auth != NoAuth {
		if auth, ok = route.Auth.parse(req.Header.Get("Authorization")); !ok || !h.secrets[api.Name].matches(auth.credential) {
			return nil, nil, &refusal{status: http.StatusUnauthorized, reason: "the client secret is missing or wrong", challenge: route.Auth.challenge()}
		}
	}
	r, err := newHTTPRequest(req, path)
	var payloads []approval.HTTPRequestPayload
	if err == nil {
		payloads, err = api.payloads(r, apiLookups{h, api})
	}
	var refusing refusingError
	switch {
	case errors.As(err, &refusing):
		status, ids := refusing.refuse(h, r, api)
		return nil, ids, &refusal{status: status, reason: string(api.Name) + ": " + refusing.Error()}
	case err != nil:
		return nil, nil, &refusal{status: http.StatusBadRequest, reason: err.Error()}
	}
	ids, refused := h.approve(req.Context(), payloads)
	if refused != nil {
		return nil, ids, refused
	}
	upstream := req.Clone(req.Context())
	if err := h.authorize(upstream, api, auth); err != nil {
		slog.Error("authorizing upstream", "api", api.Name, "error", err)
		return nil, ids, &refusal{status: http.StatusBadGateway, reason: "the upstream secret is unavailable"}
	}
	return upstream, ids, nil
}

// Sets the request's Authorization to auth with the API's secret in place of
// its credential, unless auth's scheme is NoAuth. Errors when the secret cannot
// be read.
func (h clientHandler) authorize(req *http.Request, api *API, auth authorization) error {
	if auth.scheme == NoAuth {
		return nil
	}
	secret, err := h.backend.Read(req.Context(), api.secretAttributes())
	if err != nil {
		return fmt.Errorf("reading the upstream secret: %w", err)
	}
	req.Header.Set("Authorization", auth.with(string(secret)))
	return nil
}

// Asks for approval of each payload in turn. Returns the IDs of the approval
// requests made, and the refusal of the first one that is not approved, or nil.
func (h clientHandler) approve(ctx context.Context, payloads []approval.HTTPRequestPayload) ([]approval.RequestID, *refusal) {
	var ids []approval.RequestID
	for _, payload := range payloads {
		entry, err := h.manager.RequireApproval(ctx, h.info(payload))
		ids = append(ids, entry.Request.ID)
		if err != nil {
			return ids, &refusal{status: http.StatusForbidden, reason: err.Error()}
		}
	}
	return ids, nil
}

// Returns the payload as a request from the handler's client (ADR 0014,
// ADR 0022).
func (h clientHandler) info(p approval.HTTPRequestPayload) approval.RequestInfo {
	return approval.RequestInfo{Payload: p, SenderInfo: h.client.Sender()}
}

// Records in History that the HTTP request is refused unasked, with a draft
// that declares it (ADR 0019). Returns the ID of the approval request that it
// records.
func (h clientHandler) refuse(r httpRequest, api *API, op Operation) approval.RequestID {
	payload := r.payload()
	payload.Draft = api.draft(h.client, op)
	return h.manager.Refuse(h.info(payload))
}

// Returns the draft that declares the operation and a rule that approves it
// for the client.
func (a *API) draft(client approval.ProxyClientName, op Operation) *approval.HTTPDraft {
	rule := approval.Rule{
		Action:    approval.RuleApprove,
		Client:    approval.Globs{approval.MustGlob(string(client))},
		Operation: approval.Globs{approval.MustGlob(string(op.Name.in(a.Name)))},
	}
	return &approval.HTTPDraft{
		API:       a.Name,
		Operation: configYAML([]Operation{op}),
		Rule:      configYAML([]approval.Rule{rule}),
	}
}

// Returns the value as YAML with two-space indents, as config.yaml.example
// writes it. The value marshals without an error.
func configYAML(v any) approval.ConfigYAML {
	var b strings.Builder
	e := yaml.NewEncoder(&b)
	e.SetIndent(2)
	_ = e.Encode(v)
	return approval.ConfigYAML(b.String())
}

type refusal struct {
	status int
	reason string
	// The WWW-Authenticate value that asks the client to authenticate, or empty.
	challenge string
}

func (r refusal) response(req *http.Request) *http.Response {
	resp := goproxy.NewResponse(req, goproxy.ContentTypeText, r.status, r.text()+"\n")
	if r.challenge != "" {
		resp.Header.Set("WWW-Authenticate", r.challenge)
	}
	return resp
}

func (r refusal) text() string {
	return "secrets-dispatcher: " + r.reason
}

// An error that refuses the HTTP request before anyone is asked.
type refusingError interface {
	error
	// Returns the refusal's HTTP status, and the IDs of the approval requests
	// that record it.
	refuse(h clientHandler, r httpRequest, api *API) (status int, ids []approval.RequestID)
}

var _, _ refusingError = noOperationError{}, aliasError{}

// Returns one approval payload for each operation that the HTTP request runs
// once the API's aliases read it (ADR 0019). Errors as Aliases.read and
// protocolSet.invocations do.
func (a *API) payloads(r httpRequest, l lookuper) ([]approval.HTTPRequestPayload, error) {
	r, err := a.Aliases.read(r, answeredBy(l))
	if err != nil {
		return nil, err
	}
	invs, err := a.protocols.invocations(r)
	if err != nil {
		return nil, err
	}
	payloads := make([]approval.HTTPRequestPayload, len(invs))
	for i, inv := range invs {
		payloads[i] = inv.payload(r, l)
	}
	return payloads, nil
}

// Returns the approval payload of the invocation (ADR 0021).
func (inv invocation) payload(r httpRequest, l texttmpl.Lookuper) approval.HTTPRequestPayload {
	p := r.payload()
	p.Op = inv.op.fullName
	p.Parameters = inv.params
	p.Shown = inv.shown
	p.Text = inv.op.TextTemplates.Render(inv.op.fullName, inv.templateValues(), l, inv.op.defaults)
	return p
}

// An Authorization value that a client sent, split into its parts.
type authorization struct {
	scheme AuthScheme
	// The Basic user name. Empty for other schemes.
	user string
	// The whole credential of a Bearer or token value, or a Basic password.
	credential string
}

// How each scheme is spelled in a header.
var spellings = map[AuthScheme]string{Bearer: "Bearer", Token: "token", Basic: "Basic"}

// Returns the Authorization value in the scheme, or false when the value is in
// another scheme or does not parse.
func (a AuthScheme) parse(value string) (authorization, bool) {
	scheme, cred, _ := strings.Cut(value, " ")
	if !strings.EqualFold(scheme, spellings[a]) {
		return authorization{}, false
	}
	if a != Basic {
		return authorization{scheme: a, credential: cred}, true
	}
	decoded, err := base64.StdEncoding.DecodeString(cred)
	user, password, found := strings.Cut(string(decoded), ":")
	if err != nil || !found {
		return authorization{}, false
	}
	return authorization{scheme: a, user: user, credential: password}, true
}

// Returns the WWW-Authenticate value that asks for the scheme.
func (a AuthScheme) challenge() string {
	return spellings[a] + ` realm="secrets-dispatcher"`
}

// Returns the Authorization value with another credential in place of the
// client's, in the same scheme and with the same Basic user name.
func (a authorization) with(credential string) string {
	if a.scheme == Basic {
		credential = base64.StdEncoding.EncodeToString([]byte(a.user + ":" + credential))
	}
	return spellings[a.scheme] + " " + credential
}
