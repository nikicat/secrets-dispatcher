package httpproxy

import (
	"context"
	"crypto/subtle"
	"crypto/tls"
	"errors"
	"fmt"
	"log/slog"

	"github.com/nikicat/secrets-dispatcher/internal/approval"
	dbustypes "github.com/nikicat/secrets-dispatcher/internal/dbus"
	"github.com/nikicat/secrets-dispatcher/internal/randhex"
	"github.com/nikicat/secrets-dispatcher/internal/secretservice"
)

// Reads secrets from the backend Secret Service.
type Reader interface {
	// Returns the secret of an item with the attributes. Errors with
	// secretservice.ErrNoItem when no item has them.
	Read(ctx context.Context, attrs dbustypes.Attributes) ([]byte, error)
}

type Keeper interface {
	Reader
	// Stores value in an item with props. An item with the same attributes is
	// replaced.
	Store(ctx context.Context, props dbustypes.ItemProperties, value []byte, contentType string) error
}

func (p *Proxy) loadAPIs(ctx context.Context, cfgs []APIConfig) (apis, error) {
	var apis apis
	for _, cfg := range cfgs {
		ca, err := p.loadOrMakeCA(ctx, cfg)
		if err != nil {
			return nil, fmt.Errorf("%s: the proxy's CA: %w", cfg.Name, err)
		}
		ops, err := cfg.operationsWithDefaults()
		if err != nil {
			return nil, fmt.Errorf("%s: %w", cfg.Name, err)
		}
		protocols, err := protocolsOf(ops)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", cfg.Name, err)
		}
		lookups, err := cfg.resolveLookups()
		if err != nil {
			return nil, fmt.Errorf("%s: %w", cfg.Name, err)
		}
		apis = append(apis, API{APIConfig: cfg, CA: ca, protocols: protocols, lookups: lookups})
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

// The secret that a remote's clients authenticate with to the proxy for one
// API (ADR 0014).
type ClientSecret string

// Checks whether the client sent the secret, in constant time. The zero secret
// matches nothing, so a remote with no secret for the API gets 401 (ADR 0014).
func (s ClientSecret) matches(sent string) bool {
	return s != "" && subtle.ConstantTimeCompare([]byte(s), []byte(sent)) == 1
}

// A remote's client secret for each API.
type ClientSecrets map[approval.HTTPAPIName]ClientSecret

// Returns the remote's client secret for each API. A missing or empty one is
// made and stored in the backend, and the log says how to read it (ADR 0014).
// Errors when the backend cannot be read or written, as when it is locked.
func (p *Proxy) clientSecrets(ctx context.Context, remote approval.RemoteName) (ClientSecrets, error) {
	secrets := ClientSecrets{}
	for _, a := range p.apis {
		item := clientSecretItem(remote, a.Name)
		stored, err := p.backend.Read(ctx, item.Attributes)
		if errors.Is(err, secretservice.ErrNoItem) || (err == nil && len(stored) == 0) {
			stored, err = p.makeClientSecret(ctx, item)
		}
		if err != nil {
			return nil, fmt.Errorf("%s: the client secret of %s: %w", a.Name, remote, err)
		}
		secrets[a.Name] = ClientSecret(stored)
	}
	return secrets, nil
}

func (p *Proxy) makeClientSecret(ctx context.Context, item dbustypes.ItemProperties) ([]byte, error) {
	random, err := randhex.String(32)
	if err != nil {
		return nil, err
	}
	secret := []byte("sdp_" + random)
	if err := p.backend.Store(ctx, item, secret, "text/plain"); err != nil {
		return nil, err
	}
	slog.Warn("made a new HTTP proxy client secret; give it to the remote's clients", "secret_tool", "secret-tool lookup "+item.Attributes.SecretToolArgs())
	return secret, nil
}

const application = "secrets-dispatcher"

const labelPrefix = application + " HTTP proxy"

// Returns the attributes of the dispatcher's own item for the API and the
// purpose (ADR 0014). Users type them into secret-tool, as
// docs/REMOTE-PROXY.md shows, so they must not change.
func itemAttributes(api approval.HTTPAPIName, purpose string) dbustypes.Attributes {
	return dbustypes.Attributes{"application": application, "purpose": purpose, "api": string(api)}
}

func caItem(api approval.HTTPAPIName) dbustypes.ItemProperties {
	return dbustypes.ItemProperties{
		Label:      labelPrefix + " CA: " + string(api),
		Attributes: itemAttributes(api, "http-proxy-ca"),
	}
}

// Returns the attributes of the dispatcher's own item for the API's upstream
// secret. The user stores that item (ADR 0014).
func upstreamAttributes(api approval.HTTPAPIName) dbustypes.Attributes {
	return itemAttributes(api, "http-proxy-upstream")
}

func clientSecretItem(remote approval.RemoteName, api approval.HTTPAPIName) dbustypes.ItemProperties {
	attrs := itemAttributes(api, "http-proxy-client")
	attrs["remote"] = string(remote)
	return dbustypes.ItemProperties{
		Label:      labelPrefix + " client secret: " + string(remote) + ", " + string(api),
		Attributes: attrs,
	}
}
