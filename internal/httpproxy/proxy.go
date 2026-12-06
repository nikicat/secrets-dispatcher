// Package httpproxy is the HTTP proxy of ADR 0014: it attaches credentials
// from the backend Secret Service to the requests that the user or a trust
// rule lets through.
package httpproxy

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"mime"
	"net/http"
	"net/url"
	"strings"

	"github.com/elazarl/goproxy"

	"github.com/nikicat/secrets-dispatcher/internal/approval"
	dbustypes "github.com/nikicat/secrets-dispatcher/internal/dbus"
)

// What a client sends in place of a credential.
type Placeholder string

// A credential's value, as the backend holds it.
type Secret string

// Names the service a credential is for, such as github.
type ServiceName string

// A service's credential, which the proxy attaches to the requests for its
// hosts.
type Credential struct {
	Service ServiceName
	// The attributes of the Secret Service item that holds it.
	Item dbustypes.Attributes
	// The hosts it is pinned to. The proxy intercepts TLS only for these.
	Hosts       []approval.HTTPHost
	Placeholder Placeholder
	// The service's own CA (ADR 0014), made by NewCA for exactly Hosts.
	CA tls.Certificate
}

// Reads a credential's value from the backend.
type Secrets interface {
	Secret(ctx context.Context, item dbustypes.Attributes) (Secret, error)
}

type Config struct {
	// The client every request is filed under: the remote whose socket the
	// proxy serves.
	Client      approval.ClientName
	Credentials []Credential
	Secrets     Secrets
	Manager     *approval.Manager
	// The roots that upstream servers' certificates are checked against. Nil
	// means the system's.
	RootCAs *x509.CertPool
}

type proxy struct {
	Config
	pinned map[approval.HTTPHost]*Credential
}

// Returns the HTTP credential proxy (ADR 0014) for the credentials in cfg.
// Errors when a credential has no CA, when its CA is not made by NewCA for
// exactly its hosts, or when two credentials are pinned to one host.
func New(cfg Config) (http.Handler, error) {
	pinned, err := pin(cfg.Credentials)
	if err != nil {
		return nil, err
	}
	p := &proxy{Config: cfg, pinned: pinned}

	server := goproxy.NewProxyHttpServer()
	// goproxy's default transport skips certificate checks and reads the
	// environment's proxy settings.
	server.Tr = &http.Transport{TLSClientConfig: &tls.Config{RootCAs: cfg.RootCAs}, ForceAttemptHTTP2: true}
	server.OnRequest().HandleConnectFunc(func(host string, _ *goproxy.ProxyCtx) (*goproxy.ConnectAction, string) {
		if c := p.credential(host); c != nil {
			return &goproxy.ConnectAction{Action: goproxy.ConnectMitm, TLSConfig: goproxy.TLSConfigFromCA(&c.CA)}, host
		}
		return goproxy.OkConnect, host
	})
	server.OnRequest().DoFunc(func(req *http.Request, _ *goproxy.ProxyCtx) (*http.Request, *http.Response) {
		return req, p.handle(req)
	})
	return server, nil
}

// Returns a map from each pinned host to the credential pinned to it.
func pin(creds []Credential) (map[approval.HTTPHost]*Credential, error) {
	pinned := map[approval.HTTPHost]*Credential{}
	for i := range creds {
		c := &creds[i]
		if c.CA.Leaf == nil {
			return nil, fmt.Errorf("%s: no CA", c.Service)
		}
		if err := checkScope(c.CA.Leaf, c.Hosts); err != nil {
			return nil, fmt.Errorf("%s: %w", c.Service, err)
		}
		for _, h := range c.Hosts {
			if pinned[h] != nil {
				return nil, fmt.Errorf("two credentials are pinned to %s", h)
			}
			pinned[h] = c
		}
	}
	return pinned, nil
}

// Returns the credential pinned to the host, which may carry a port, or nil.
func (p *proxy) credential(hostport string) *Credential {
	return p.pinned[approval.HTTPURL{Host: hostport}.HTTPHost()]
}

// Asks for approval of a request to a pinned host and swaps its placeholder
// once approved. Returns the response that refuses it, or nil to send it on.
func (p *proxy) handle(req *http.Request) *http.Response {
	cred := p.credential(req.URL.Host)
	if cred == nil {
		return nil
	}
	if req.URL.Scheme != "https" {
		return refuse(req, http.StatusForbidden, "a host with a credential takes only HTTPS")
	}
	payload, err := payloadOf(req)
	if err != nil {
		return refuse(req, http.StatusBadRequest, err.Error())
	}
	info := approval.RequestInfo{Payload: payload, SenderInfo: approval.SenderInfo{Client: p.Client}}
	if _, err := p.Manager.RequireApproval(req.Context(), info); err != nil {
		return refuse(req, http.StatusForbidden, err.Error())
	}
	secret, err := p.Secrets.Secret(req.Context(), cred.Item)
	if err != nil {
		slog.Error("reading a proxy credential", "host", req.URL.Host, "error", err)
		return refuse(req, http.StatusBadGateway, "the credential is unavailable")
	}
	cred.Placeholder.swap(req, secret)
	return nil
}

func refuse(req *http.Request, status int, reason string) *http.Response {
	return goproxy.NewResponse(req, goproxy.ContentTypeText, status, "secrets-dispatcher: "+reason+"\n")
}

// Returns the request as an approval shows it. Reads the whole body and puts
// it back.
func payloadOf(req *http.Request) (approval.HTTPRequestPayload, error) {
	// ponytail: buffers the whole body, as ADR 0014 accepts; cap it if a push
	// outgrows memory.
	body, err := io.ReadAll(req.Body)
	if err != nil {
		return approval.HTTPRequestPayload{}, fmt.Errorf("reading the body: %w", err)
	}
	req.Body = io.NopCloser(bytes.NewReader(body))
	return approval.HTTPRequestPayload{
		Method: approval.HTTPMethod(req.Method),
		URL:    approval.HTTPURL{URL: *req.URL},
		Body:   bodyJSON(req.Header.Get("Content-Type"), body),
	}, nil
}

// Returns the body in the form that HTTPRequestPayload.Body holds.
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

// Replaces the placeholder with the secret in the request's header values,
// path and query, and inside a Basic Authorization header's decoded
// credentials (ADR 0014).
func (ph Placeholder) swap(req *http.Request, secret Secret) {
	s := string(secret)
	for name, values := range req.Header {
		for i, v := range values {
			values[i] = ph.swapHeader(name, v, s)
		}
	}
	req.URL.Path = strings.ReplaceAll(req.URL.Path, string(ph), s)
	req.URL.RawPath = strings.ReplaceAll(req.URL.RawPath, string(ph), url.PathEscape(s))
	req.URL.RawQuery = strings.ReplaceAll(req.URL.RawQuery, string(ph), url.QueryEscape(s))
}

func (ph Placeholder) swapHeader(name, value, secret string) string {
	if encoded, ok := strings.CutPrefix(value, "Basic "); ok && http.CanonicalHeaderKey(name) == "Authorization" {
		if creds, err := base64.StdEncoding.DecodeString(encoded); err == nil {
			return "Basic " + base64.StdEncoding.EncodeToString([]byte(strings.ReplaceAll(string(creds), string(ph), secret)))
		}
	}
	return strings.ReplaceAll(value, string(ph), secret)
}
