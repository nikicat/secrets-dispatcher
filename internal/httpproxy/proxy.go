// Package httpproxy is the HTTP proxy of ADR 0014. A remote's clients
// authenticate to it with their own secrets, and the requests that the user or
// a rule lets through go upstream with the upstream secret instead.
package httpproxy

import (
	"cmp"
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
	dbustypes "github.com/nikicat/secrets-dispatcher/internal/dbus"
	"github.com/nikicat/secrets-dispatcher/internal/logging"
	"github.com/nikicat/secrets-dispatcher/internal/strs"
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

// Checks whether the pattern matches only hosts among the API's hosts.
func (p HostPattern) in(hosts []approval.HTTPHost) bool {
	return p.IsZero() || slices.Contains(hosts, p.HTTPHost)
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
	Secret     dbustypes.Attributes `yaml:"secret,omitempty"`
	Operations []Operation          `yaml:"operations,omitempty"`
}

// Errors when a field is missing, when a route or an operation names a host
// the API does not list, or when two operations share a name. Each field's
// type checks its own value when the config is read.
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
		switch {
		case r.Auth == "":
			return fmt.Errorf("%s: routes[%d]: no auth", c.Name, i)
		case !r.Host.in(c.Hosts):
			return fmt.Errorf("%s: routes[%d]: host %s is not one of the API's hosts", c.Name, i, r.Host)
		}
	}
	for i, o := range c.Operations {
		if err := o.validate(c.Hosts); err != nil {
			return fmt.Errorf("%s: operations[%d]: %w", c.Name, i, err)
		}
	}
	if i := strs.FirstRepeat(c.Operations, func(o Operation) approval.OperationName { return o.Name }); i >= 0 {
		return fmt.Errorf("%s: operations[%d]: duplicate name %q", c.Name, i, c.Operations[i].Name)
	}
	return nil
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
func (c APIConfig) secretAttributes() dbustypes.Attributes {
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
	CA        tls.Certificate
	protocols protocolSet
}

type Config struct {
	Backend Keeper
	Manager *approval.Manager
	APIs    APIConfigs
	// The roots that upstream servers' certificates are checked against. Nil
	// means the system's.
	RootCAs *x509.CertPool
}

// The HTTP credential proxy (ADR 0014). Every remote shares it, and Handler
// gives each remote its own handler.
type Proxy struct {
	backend   Keeper
	manager   *approval.Manager
	apis      apis
	byHost    map[approval.HTTPHost]*API
	transport *http.Transport
	caCerts   http.Handler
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

// The proxy as one remote's socket serves it. The socket names the remote, so
// every request is filed under the remote's client (ADR 0014).
type remoteHandler struct {
	*Proxy
	client  approval.ClientName
	logger  *logging.Logger
	secrets ClientSecrets
}

// Returns the handler for one remote's proxy socket (ADR 0014). Errors as
// clientSecrets does.
func (p *Proxy) Handler(ctx context.Context, remote approval.RemoteName) (http.Handler, error) {
	secrets, err := p.clientSecrets(ctx, remote)
	if err != nil {
		return nil, err
	}
	client := remote.Client()
	h := remoteHandler{Proxy: p, client: client, logger: logging.New(client), secrets: secrets}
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

// Returns a handler that serves each API's CA certificate at /ca/<api>.pem
// (ADR 0014).
func (apis apis) caCertificates() http.Handler {
	mux := http.NewServeMux()
	for _, a := range apis {
		cert := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: a.CA.Leaf.Raw})
		mux.HandleFunc("GET "+caPath(a.Name), func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", pemType)
			w.Write(cert) //nolint:errcheck // the remote sees a short body
		})
	}
	return mux
}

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
func (h remoteHandler) onRequest(req *http.Request, ctx *goproxy.ProxyCtx) (*http.Request, *http.Response) {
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

// Asks for approval of the operations that an HTTP request to an API's host
// runs (ADR 0019). Returns the HTTP request to send upstream. On a route with
// auth, that is a copy that carries the upstream secret. A request to a host
// that no API lists goes on as it came (ADR 0014). Returns the refusal instead
// when the request may not go upstream. Returns the IDs of the approval requests
// that it made either way.
func (h remoteHandler) forward(req *http.Request) (*http.Request, []approval.RequestID, *refusal) {
	host := approval.HTTPURL{URL: *req.URL}.HTTPHost()
	api := h.byHost[host]
	if api == nil {
		return req, nil, nil
	}
	if req.URL.Scheme != "https" {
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
	var auth authorization
	if route.Auth != NoAuth {
		if auth, ok = route.Auth.parse(req.Header.Get("Authorization")); !ok || !h.secrets[api.Name].matches(auth.credential) {
			return nil, nil, &refusal{status: http.StatusUnauthorized, reason: "the client secret is missing or wrong", challenge: route.Auth.challenge()}
		}
	}
	r, err := newHTTPRequest(req, path)
	var payloads []approval.HTTPRequestPayload
	if err == nil {
		payloads, err = api.payloads(r)
	}
	var none noOperationError
	switch {
	case errors.As(err, &none):
		return nil, []approval.RequestID{h.refuse(r, api, none.draft)}, &refusal{status: http.StatusForbidden, reason: string(api.Name) + ": " + none.Error()}
	case err != nil:
		return nil, nil, &refusal{status: http.StatusBadRequest, reason: err.Error()}
	}
	ids, refused := h.approve(req.Context(), payloads)
	if refused != nil {
		return nil, ids, refused
	}
	if route.Auth == NoAuth {
		return req, ids, nil
	}
	secret, err := h.backend.Read(req.Context(), api.secretAttributes())
	if err != nil {
		slog.Error("reading the upstream secret", "api", api.Name, "error", err)
		return nil, ids, &refusal{status: http.StatusBadGateway, reason: "the upstream secret is unavailable"}
	}
	upstream := req.Clone(req.Context())
	upstream.Header.Set("Authorization", auth.with(string(secret)))
	return upstream, ids, nil
}

// Asks for approval of each payload in turn. Returns the IDs of the approval
// requests made, and the refusal of the first one that is not approved, or nil.
func (h remoteHandler) approve(ctx context.Context, payloads []approval.HTTPRequestPayload) ([]approval.RequestID, *refusal) {
	var ids []approval.RequestID
	for _, payload := range payloads {
		id, _, err := h.manager.RequireApproval(ctx, h.info(payload))
		ids = append(ids, id)
		if err != nil {
			return ids, &refusal{status: http.StatusForbidden, reason: err.Error()}
		}
	}
	return ids, nil
}

// Returns the payload as a request from the remote's client (ADR 0014).
func (h remoteHandler) info(p approval.HTTPRequestPayload) approval.RequestInfo {
	return approval.RequestInfo{Payload: p, SenderInfo: approval.SenderInfo{Client: h.client}}
}

// Records in History that the HTTP request is refused unasked, with a draft
// that declares it (ADR 0019). Returns the ID of the approval request that it
// records.
func (h remoteHandler) refuse(r httpRequest, api *API, op Operation) approval.RequestID {
	payload := r.payload()
	payload.Draft = api.draft(h.client, op)
	return h.manager.Refuse(h.info(payload))
}

// Returns the draft that declares the operation and a rule that approves it
// for the client.
func (a *API) draft(client approval.ClientName, op Operation) *approval.HTTPDraft {
	rule := approval.Rule{
		Action:    approval.RuleApprove,
		Client:    approval.MustGlob(string(client)),
		Operation: approval.Globs{approval.MustGlob(string(a.operation(op.Name)))},
	}
	return &approval.HTTPDraft{
		API:       a.Name,
		Operation: configYAML([]Operation{op}),
		Rule:      configYAML([]approval.Rule{rule}),
	}
}

// Returns the name that rules match for the API's operation, such as
// github.issues.comment.
func (a *API) operation(name approval.OperationName) approval.OperationName {
	return approval.OperationName(string(a.Name) + "." + string(name))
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
	resp := goproxy.NewResponse(req, goproxy.ContentTypeText, r.status, "secrets-dispatcher: "+r.reason+"\n")
	if r.challenge != "" {
		resp.Header.Set("WWW-Authenticate", r.challenge)
	}
	return resp
}

// Returns one approval payload for each operation that the HTTP request runs
// (ADR 0019). Errors as the API's protocols do when the body does not decode,
// or when the HTTP request runs something that is none of the API's operations.
func (a *API) payloads(r httpRequest) ([]approval.HTTPRequestPayload, error) {
	invs, err := a.protocols.invocations(r)
	if err != nil {
		return nil, err
	}
	payloads := make([]approval.HTTPRequestPayload, len(invs))
	for i, inv := range invs {
		payloads[i] = a.payload(r, inv)
	}
	return payloads, nil
}

// Returns the approval payload of one operation that the HTTP request runs.
// Without a template, its action is the operation's name, its object the
// parameters' values joined by slashes, and its description the shown fields
// (ADR 0021).
func (a *API) payload(r httpRequest, inv invocation) approval.HTTPRequestPayload {
	p := r.payload()
	p.Op = a.operation(inv.op.Name)
	p.Parameters = inv.params
	p.Shown = inv.shown
	text, err := inv.text()
	if err != nil {
		slog.Warn("an operation's template failed; the approval shows the default text", "operation", p.Op, "error", err)
	}
	p.Act = approval.NewAction(cmp.Or(text.action, string(p.Op)))
	p.Tgt = approval.NewTargetName(cmp.Or(text.target, joinedValues(inv.params)))
	p.Desc = inv.shown.Description()
	if text.description != "" {
		p.Desc = approval.DescriptionOf(text.description)
	}
	return p
}

// Returns the parameters' values joined by slashes, several values of one
// parameter by commas, such as alice/x/42.
func joinedValues(ps approval.Params) string {
	words := make([]string, len(ps))
	for i, p := range ps {
		words[i] = strings.Join(p.Values, ",")
	}
	return strings.Join(words, "/")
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
