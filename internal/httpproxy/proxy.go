// Package httpproxy is the HTTP proxy of ADR 0014. A remote's clients
// authenticate to it with their own secrets, and the requests that the user or
// a rule lets through go upstream with the upstream secret instead.
package httpproxy

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"log/slog"
	"mime"
	"net/http"
	"net/url"
	"slices"
	"strings"

	"github.com/elazarl/goproxy"

	"github.com/nikicat/secrets-dispatcher/internal/approval"
	dbustypes "github.com/nikicat/secrets-dispatcher/internal/dbus"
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

// Errors when the scheme is not one of authSchemes.
func (a *AuthScheme) UnmarshalText(text []byte) error {
	if !slices.Contains(authSchemes, AuthScheme(text)) {
		return fmt.Errorf("unknown auth %q: must be one of %v", text, authSchemes)
	}
	*a = AuthScheme(text)
	return nil
}

// A set of requests to an API that authenticate the same way (ADR 0014).
type Route struct {
	// The zero host matches every host of the API.
	Host approval.HTTPHost `yaml:"host,omitempty"`
	// Matched against the URL's path. The zero glob matches every path.
	Path approval.Glob `yaml:"path,omitempty"`
	Auth AuthScheme    `yaml:"auth"`
}

func (r Route) matches(host approval.HTTPHost, path string) bool {
	return (r.Host.IsZero() || r.Host == host) && r.Path.Admits(path)
}

// An API as the config declares it. An API is declared, not coded (ADR 0014).
type APIConfig struct {
	Name  approval.HTTPAPIName `yaml:"name"`
	Hosts []approval.HTTPHost  `yaml:"hosts"`
	// The first route that matches a request decides it. A request that none
	// matches is refused.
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
		case !r.Host.IsZero() && !slices.Contains(c.Hosts, r.Host):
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

// Returns the first operation that a request with the method to the host and
// path is, with its parameters, or false.
func (c APIConfig) operation(method string, host approval.HTTPHost, path string) (Operation, approval.Params, bool) {
	for _, o := range c.Operations {
		if params, ok := o.Request.match(method, host, path); ok {
			return o, params, true
		}
	}
	return Operation{}, nil, false
}

// Returns the first route that matches a request to the host and path, or
// false.
func (c APIConfig) route(host approval.HTTPHost, path string) (Route, bool) {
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

// Errors when an API fails Validate, when two APIs share a name, or when a
// host belongs to two APIs. A name picks the API's CA and backend items, and a
// host picks the CA that its certificates come from, so both must be unique
// (ADR 0014). at is the index of the failing API.
func ValidateAPIs(apis []APIConfig) (at int, err error) {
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
}

type Config struct {
	Backend Keeper
	Manager *approval.Manager
	APIs    []APIConfig
	// The roots that upstream servers' certificates are checked against. Nil
	// means the system's.
	RootCAs *x509.CertPool
}

// The HTTP credential proxy (ADR 0014). Every remote shares it, and Handler
// gives each remote its own handler.
type Proxy struct {
	backend   Keeper
	manager   *approval.Manager
	apis      []API
	byHost    map[approval.HTTPHost]*API
	transport *http.Transport
	caCerts   http.Handler
}

// Returns the proxy for the APIs in cfg, each with its CA. A CA that is
// missing, unreadable or that checkScope rejects is replaced. The new CA is
// stored in the backend, and every remote must trust it anew (ADR 0014). Errors
// as ValidateAPIs does, and when the backend cannot be read or written, as when
// it is locked.
func New(ctx context.Context, cfg Config) (*Proxy, error) {
	if at, err := ValidateAPIs(cfg.APIs); err != nil {
		return nil, fmt.Errorf("API %d: %w", at, err)
	}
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
	p.byHost = byHost(p.apis)
	p.caCerts = caCertificates(p.apis)
	return p, nil
}

// The proxy as one remote's socket serves it. The socket names the remote, so
// every request is filed under the remote's client (ADR 0014).
type remoteHandler struct {
	*Proxy
	client  approval.ClientName
	secrets ClientSecrets
}

// Returns the handler for one remote's proxy socket (ADR 0014). Errors as
// clientSecrets does.
func (p *Proxy) Handler(ctx context.Context, remote approval.RemoteName) (http.Handler, error) {
	secrets, err := p.clientSecrets(ctx, remote)
	if err != nil {
		return nil, err
	}
	h := remoteHandler{Proxy: p, client: remote.Client(), secrets: secrets}
	server := goproxy.NewProxyHttpServer()
	server.Tr = p.transport
	server.OnRequest().HandleConnectFunc(func(host string, _ *goproxy.ProxyCtx) (*goproxy.ConnectAction, string) {
		if a := p.api(host); a != nil {
			return &goproxy.ConnectAction{Action: goproxy.ConnectMitm, TLSConfig: goproxy.TLSConfigFromCA(&a.CA)}, host
		}
		return goproxy.OkConnect, host
	})
	server.OnRequest().DoFunc(func(req *http.Request, _ *goproxy.ProxyCtx) (*http.Request, *http.Response) {
		return h.handle(req)
	})
	server.NonproxyHandler = p.caCerts
	return server, nil
}

// Returns a handler that serves each API's CA certificate at /ca/<api>.pem
// (ADR 0014).
func caCertificates(apis []API) http.Handler {
	mux := http.NewServeMux()
	for _, a := range apis {
		cert := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: a.CA.Leaf.Raw})
		mux.HandleFunc("GET /ca/"+string(a.Name)+".pem", func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", pemType)
			w.Write(cert) //nolint:errcheck // the remote sees a short body
		})
	}
	return mux
}

// Returns a map from each host to the API it belongs to.
func byHost(apis []API) map[approval.HTTPHost]*API {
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

// Asks for approval of a request to an API's host as the operation that it is.
// Returns the request to send upstream, or the response that refuses it. A
// request that is no operation of the API is refused (ADR 0019). On a route
// with auth, the request sent upstream is a copy that carries the upstream
// secret (ADR 0014). A request to any other host goes on as it came.
func (h remoteHandler) handle(req *http.Request) (*http.Request, *http.Response) {
	host := approval.HTTPURL{URL: *req.URL}.HTTPHost()
	api := h.byHost[host]
	if api == nil {
		return req, nil
	}
	if req.URL.Scheme != "https" {
		return req, refuse(req, http.StatusForbidden, "an API's host takes only HTTPS")
	}
	route, ok := api.route(host, req.URL.Path)
	if !ok {
		return req, refuse(req, http.StatusForbidden, "no route of "+string(api.Name)+" matches the request")
	}
	var auth authorization
	if route.Auth != NoAuth {
		if auth, ok = route.Auth.parse(req.Header.Get("Authorization")); !ok || !h.secrets[api.Name].matches(auth.credential) {
			return req, unauthorized(req, route.Auth)
		}
	}
	op, params, ok := api.operation(req.Method, host, req.URL.Path)
	if !ok {
		// ponytail: refused unasked; T390d8 adds the notification and the draft.
		return req, refuse(req, http.StatusForbidden, "no operation of "+string(api.Name)+" matches the request")
	}
	if refusal := h.approve(req, api.Name, op, params); refusal != nil {
		return req, refusal
	}
	if route.Auth == NoAuth {
		return req, nil
	}
	secret, err := h.backend.Read(req.Context(), api.secretAttributes())
	if err != nil {
		slog.Error("reading the upstream secret", "api", api.Name, "error", err)
		return req, refuse(req, http.StatusBadGateway, "the upstream secret is unavailable")
	}
	upstream := req.Clone(req.Context())
	upstream.Header.Set("Authorization", auth.with(string(secret)))
	return upstream, nil
}

func (h remoteHandler) approve(req *http.Request, api approval.HTTPAPIName, op Operation, params approval.Params) *http.Response {
	payload, err := payloadOf(req, api, op, params)
	if err != nil {
		return refuse(req, http.StatusBadRequest, err.Error())
	}
	info := approval.RequestInfo{Payload: payload, SenderInfo: approval.SenderInfo{Client: h.client}}
	if _, err := h.manager.RequireApproval(req.Context(), info); err != nil {
		return refuse(req, http.StatusForbidden, err.Error())
	}
	return nil
}

// Returns the response that asks the client to authenticate in the scheme.
func unauthorized(req *http.Request, scheme AuthScheme) *http.Response {
	resp := refuse(req, http.StatusUnauthorized, "the client secret is missing or wrong")
	resp.Header.Set("WWW-Authenticate", scheme.challenge())
	return resp
}

func refuse(req *http.Request, status int, reason string) *http.Response {
	return goproxy.NewResponse(req, goproxy.ContentTypeText, status, "secrets-dispatcher: "+reason+"\n")
}

// Returns the request to the API as an approval shows it: the operation, its
// parameters and the body fields that it shows (ADR 0019). Reads the whole
// body and puts it back.
func payloadOf(req *http.Request, api approval.HTTPAPIName, op Operation, params approval.Params) (approval.HTTPRequestPayload, error) {
	// ponytail: buffers the whole body, as ADR 0014 accepts; cap it if a push
	// outgrows memory.
	body, err := io.ReadAll(req.Body)
	if err != nil {
		return approval.HTTPRequestPayload{}, fmt.Errorf("reading the body: %w", err)
	}
	req.Body = io.NopCloser(bytes.NewReader(body))
	asJSON := bodyJSON(req.Header.Get("Content-Type"), body)
	return approval.HTTPRequestPayload{
		Op:         approval.OperationName(string(api) + "." + string(op.Name)),
		PathParams: params,
		Shown:      op.shown(asJSON),
		Method:     approval.HTTPMethod(req.Method),
		URL:        approval.HTTPURL{URL: *req.URL},
		Decoded:    decode(req, body, asJSON),
	}, nil
}

// Returns the body as JSON: a JSON body compacted, form fields as an object.
// Returns nil when the body is empty, does not parse, or is of another type.
func bodyJSON(contentType string, body []byte) json.RawMessage {
	if len(body) == 0 {
		return nil
	}
	mediaType, _, _ := mime.ParseMediaType(contentType)
	switch {
	case mediaType == "application/json" || strings.HasSuffix(mediaType, "+json"):
		var b bytes.Buffer
		if json.Compact(&b, body) != nil {
			return nil
		}
		return b.Bytes()
	case mediaType == "application/x-www-form-urlencoded":
		form, err := url.ParseQuery(string(body))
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
