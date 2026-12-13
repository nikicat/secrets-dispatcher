package httpproxy

import (
	"context"
	"crypto/subtle"
	"crypto/tls"
	"errors"
	"fmt"
	"log/slog"

	"github.com/nikicat/secrets-dispatcher/internal/approval"
	"github.com/nikicat/secrets-dispatcher/internal/dbus"
	"github.com/nikicat/secrets-dispatcher/internal/randhex"
	"github.com/nikicat/secrets-dispatcher/internal/secretservice"
)

// Reads secrets from the backend Secret Service.
type Reader interface {
	// Returns the secret of an item with the attributes. Errors with
	// secretservice.ErrNoItem when no item has them.
	Read(ctx context.Context, attrs dbus.Attributes) ([]byte, error)
}

type Keeper interface {
	Reader
	// Stores value in an item with props. An item with the same attributes is
	// replaced.
	Store(ctx context.Context, props dbus.ItemProperties, value []byte, contentType string) error
}

func (p *Proxy) loadAPIs(ctx context.Context, cfgs []APIConfig) (apis, error) {
	var apis apis
	for _, cfg := range cfgs {
		ca, err := p.loadOrMakeCA(ctx, cfg)
		if err != nil {
			return nil, fmt.Errorf("%s: the proxy's CA: %w", cfg.Name, err)
		}
		resolved, err := cfg.resolve()
		if err != nil {
			return nil, fmt.Errorf("%s: %w", cfg.Name, err)
		}
		apis = append(apis, API{cfg, ca, resolved})
	}
	return apis, nil
}

func (p *Proxy) loadOrMakeCA(ctx context.Context, cfg APIConfig) (tls.Certificate, error) {
	item := caItem(cfg.Name)
	stored, why := p.backend.Read(ctx, item.Attributes)
	if why != nil && !errors.Is(why, secretservice.ErrNoItem) {
		return tls.Certificate{}, why
	}
	if why == nil {
		ca, err := CAPEM(stored).certificateFor(cfg.Hosts)
		if err == nil {
			return ca, nil
		}
		why = err
	}
	caPEM, err := NewCA(cfg.Name, cfg.Hosts)
	if err != nil {
		return tls.Certificate{}, err
	}
	if err := p.backend.Store(ctx, item, caPEM, pemType); err != nil {
		return tls.Certificate{}, err
	}
	slog.Warn("made a new HTTP proxy CA; remotes must trust it anew", "api", cfg.Name, "hosts", cfg.Hosts, "reason", why)
	return caPEM.Certificate()
}

// The secret that a client authenticates with to the proxy for one
// API (ADR 0014, ADR 0022).
type ClientSecret string

// Checks whether the client sent the secret, in constant time. The zero secret
// matches nothing, so a client with no secret for the API gets 401 (ADR 0014,
// ADR 0022).
func (s ClientSecret) matches(sent string) bool {
	return s != "" && subtle.ConstantTimeCompare([]byte(s), []byte(sent)) == 1
}

// A client's secret for each API.
type ClientSecrets map[approval.HTTPAPIName]ClientSecret

// Returns the client's secret for each API. Errors when the backend
// cannot be read or written, as when it is locked.
func (p *Proxy) clientSecrets(ctx context.Context, client approval.ClientName) (ClientSecrets, error) {
	secrets := ClientSecrets{}
	for _, a := range p.apis {
		secret, err := p.clientSecret(ctx, client, a.Name)
		if err != nil {
			return nil, fmt.Errorf("%s: the client secret of %s: %w", a.Name, client, err)
		}
		secrets[a.Name] = secret
	}
	return secrets, nil
}

// Returns the client's secret for the API. A missing or empty one is
// made and stored in the backend, and the log says how to read it (ADR 0014).
func (p *Proxy) clientSecret(ctx context.Context, client approval.ClientName, api approval.HTTPAPIName) (ClientSecret, error) {
	secret, err := ReadClientSecret(ctx, p.backend, client, api)
	if errors.Is(err, secretservice.ErrNoItem) || (err == nil && secret == "") {
		return p.makeClientSecret(ctx, client, api)
	}
	return secret, err
}

func (p *Proxy) makeClientSecret(ctx context.Context, client approval.ClientName, api approval.HTTPAPIName) (ClientSecret, error) {
	random, err := randhex.String(32)
	if err != nil {
		return "", err
	}
	secret := "sdp_" + random
	item := clientSecretItem(client, api)
	if err := p.backend.Store(ctx, item, []byte(secret), "text/plain"); err != nil {
		return "", err
	}
	slog.Warn("made a new HTTP proxy client secret; give it to its client", "item", item.Label, "read", "secrets-dispatcher client-secret "+string(client)+" "+string(api))
	return ClientSecret(secret), nil
}

const application = "secrets-dispatcher"

const labelPrefix = application + " HTTP proxy"

// Returns the attributes of the dispatcher's own item for the API and the
// purpose (ADR 0014). Users type an upstream secret's into secret-tool, as
// docs/REMOTE-PROXY.md shows, so they must not change.
func itemAttributes(api approval.HTTPAPIName, purpose string) dbus.Attributes {
	return dbus.Attributes{"application": application, "purpose": purpose, "api": string(api)}
}

func caItem(api approval.HTTPAPIName) dbus.ItemProperties {
	return dbus.ItemProperties{
		Label:      labelPrefix + " CA: " + string(api),
		Attributes: itemAttributes(api, "http-proxy-ca"),
	}
}

// Returns the attributes of the dispatcher's own item for the API's upstream
// secret. The user stores that item (ADR 0014).
func upstreamAttributes(api approval.HTTPAPIName) dbus.Attributes {
	return itemAttributes(api, "http-proxy-upstream")
}

// Returns the client's secret for the API, which the client's tools
// send to the proxy (ADR 0022). Errors with secretservice.ErrNoItem until the
// client's proxy handler has loaded, as LazyProxy.Handler says.
func ReadClientSecret(ctx context.Context, r Reader, client approval.ClientName, api approval.HTTPAPIName) (ClientSecret, error) {
	secret, err := r.Read(ctx, clientSecretItem(client, api).Attributes)
	return ClientSecret(secret), err
}

func clientSecretItem(client approval.ClientName, api approval.HTTPAPIName) dbus.ItemProperties {
	attrs := clientSecretAttributes(client)
	attrs["api"] = string(api)
	return dbus.ItemProperties{
		Label:      labelPrefix + " client secret: " + string(client) + ", " + string(api),
		Attributes: attrs,
	}
}

// Returns the attributes that every client secret item of the client has.
func clientSecretAttributes(client approval.ClientName) dbus.Attributes {
	return dbus.Attributes{"application": application, "purpose": "http-proxy-client", "client": string(client)}
}

// Returns the rule that lets the bus read the client's own client secrets
// without asking, since they work only at the proxy (ADR 0022).
func OwnClientSecretsRule(bus, client approval.ClientName) approval.ConfigRule {
	params := map[approval.ParamName]approval.Globs{}
	for key, value := range clientSecretAttributes(client) {
		params[approval.AttributeParam(key)] = approval.Globs{approval.LiteralGlob(value)}
	}
	return approval.ConfigRule{
		Name:      approval.RuleLabel("own client secrets: " + client),
		Action:    approval.RuleApprove,
		Client:    approval.LiteralGlob(string(bus)),
		Operation: approval.Globs{approval.LiteralGlob(string(approval.OperationSecretRead))},
		Params:    params,
	}
}
