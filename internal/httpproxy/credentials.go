package httpproxy

import (
	"context"
	"crypto/subtle"
	"crypto/tls"
	"errors"
	"fmt"
	"log/slog"
	"strings"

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
		secret, err := p.clientSecret(ctx, ClientSecretID{Client: client, API: a.Name})
		if err != nil {
			return nil, err
		}
		secrets[a.Name] = secret
	}
	return secrets, nil
}

// Returns the client secret. A missing or empty one is made and stored in the
// backend, and the log says how to read it (ADR 0014).
func (p *Proxy) clientSecret(ctx context.Context, id ClientSecretID) (ClientSecret, error) {
	secret, err := ReadClientSecret(ctx, p.backend, id)
	if errors.Is(err, secretservice.ErrNoItem) || (err == nil && secret == "") {
		return p.makeClientSecret(ctx, id)
	}
	return secret, err
}

func (p *Proxy) makeClientSecret(ctx context.Context, id ClientSecretID) (ClientSecret, error) {
	random, err := randhex.String(32)
	if err != nil {
		return "", err
	}
	secret := "sdp_" + random
	item := id.item()
	if err := p.backend.Store(ctx, item, []byte(secret), "text/plain"); err != nil {
		return "", fmt.Errorf("storing %s: %w", id, err)
	}
	slog.Warn("made a new HTTP proxy client secret; give it to its client", "item", item.Label, "read", id.readCommand())
	return ClientSecret(secret), nil
}

// The name of the program that ReadArgs are given to.
const programName = "secrets-dispatcher"

// The value of the application attribute of the dispatcher's own items.
const application = "secrets-dispatcher"

const labelPrefix = application + " HTTP proxy"

// The names of the attributes that the dispatcher's own items are found by (ADR 0014).
const (
	applicationAttribute dbus.AttributeName = "application"
	purposeAttribute     dbus.AttributeName = "purpose"
	apiAttribute         dbus.AttributeName = "api"
	clientAttribute      dbus.AttributeName = "client"
)

// What one of the dispatcher's own items holds (ADR 0014).
type itemPurpose string

const (
	purposeCA       itemPurpose = "http-proxy-ca"
	purposeUpstream itemPurpose = "http-proxy-upstream"
	purposeClient   itemPurpose = "http-proxy-client"
)

// Returns the attributes that every item of the purpose has (ADR 0014).
func (p itemPurpose) attributes() dbus.Attributes {
	return dbus.Attributes{applicationAttribute: application, purposeAttribute: string(p)}
}

// Returns the attributes of the purpose's item for the API (ADR 0014).
func (p itemPurpose) apiAttributes(api approval.HTTPAPIName) dbus.Attributes {
	attrs := p.attributes()
	attrs[apiAttribute] = string(api)
	return attrs
}

func caItem(api approval.HTTPAPIName) dbus.ItemProperties {
	return dbus.ItemProperties{
		Label:      labelPrefix + " CA: " + string(api),
		Attributes: purposeCA.apiAttributes(api),
	}
}

// Returns the attributes of the dispatcher's own item for the API's upstream
// secret. The user stores that item with secret-tool, as docs/REMOTE-PROXY.md
// shows, so these attributes must not change (ADR 0014).
func upstreamAttributes(api approval.HTTPAPIName) dbus.Attributes {
	return purposeUpstream.apiAttributes(api)
}

// One client's secret for one API (ADR 0022).
type ClientSecretID struct {
	Client approval.ClientName
	API    approval.HTTPAPIName
}

func (id ClientSecretID) String() string {
	return "the client secret of " + string(id.Client) + " for " + string(id.API)
}

// The subcommand that prints a client secret.
const clientSecretCommand = "client-secret"

// Returns the subcommand and its arguments that print the secret.
func (id ClientSecretID) ReadArgs() []string {
	return []string{clientSecretCommand, string(id.Client), string(id.API)}
}

// Returns the command line that prints the secret.
func (id ClientSecretID) readCommand() string {
	return strings.Join(append([]string{programName}, id.ReadArgs()...), " ")
}

func (id ClientSecretID) item() dbus.ItemProperties {
	attrs := clientSecretAttributes(id.Client)
	attrs[apiAttribute] = string(id.API)
	return dbus.ItemProperties{
		Label:      labelPrefix + " client secret: " + string(id.Client) + ", " + string(id.API),
		Attributes: attrs,
	}
}

// Returns the client secret, which the client's tools send to the proxy
// (ADR 0022). Errors with secretservice.ErrNoItem until the client's proxy
// handler has loaded, as LazyProxy.Handler says.
func ReadClientSecret(ctx context.Context, r Reader, id ClientSecretID) (ClientSecret, error) {
	secret, err := r.Read(ctx, id.item().Attributes)
	if err != nil {
		return "", fmt.Errorf("%s: %w", id, err)
	}
	return ClientSecret(secret), nil
}

// Returns the attributes that every client secret item of the client has.
func clientSecretAttributes(client approval.ClientName) dbus.Attributes {
	attrs := purposeClient.attributes()
	attrs[clientAttribute] = string(client)
	return attrs
}

// Returns the rule that lets the client read its own client secrets without
// asking (ADR 0022).
func OwnClientSecretsRule(client approval.ProxyClient) approval.ConfigRule {
	return approval.ConfigRule{
		Name: approval.RuleLabel("own client secrets: " + client.Client()),
		Rule: approval.ExactApproveRule(client.Bus(), approval.OperationSecretRead, approval.AttributeParams(clientSecretAttributes(client.Client()))),
	}
}
