package config

import (
	"fmt"
	"net"

	"github.com/nikicat/secrets-dispatcher/internal/apiclient"
)

// The host:port on which serve's HTTP API and web UI listen, such as
// DefaultListenAddr.
type ListenAddr string

func (a ListenAddr) String() string { return string(a) }

// Parses a listen address. An empty text is unset (ARCHITECTURE.md, "Command
// line and settings"). Errors when text is not a host:port.
func (a *ListenAddr) UnmarshalText(text []byte) error {
	if err := parseHostPort(text); err != nil {
		return err
	}
	*a = ListenAddr(text)
	return nil
}

// Returns a, or DefaultListenAddr when a is empty.
func (a ListenAddr) OrDefault() ListenAddr {
	if a == "" {
		return DefaultListenAddr
	}
	return a
}

// Returns the root URL of the API and the web UI.
func (a ListenAddr) BaseURL() apiclient.BaseURL { return apiclient.BaseURL("http://" + string(a)) }

// The host:port on which serve's HTTPS listener faces other hosts (ADR 0025).
type HTTPSAddr string

// Parses an HTTPS address. An empty text is unset. Errors as parseHostPort does.
func (a *HTTPSAddr) UnmarshalText(text []byte) error {
	if err := parseHostPort(text); err != nil {
		return err
	}
	*a = HTTPSAddr(text)
	return nil
}

// Errors when a non-empty text is not a host:port.
func parseHostPort(text []byte) error {
	if len(text) == 0 {
		return nil
	}
	if _, _, err := net.SplitHostPort(string(text)); err != nil {
		return fmt.Errorf("listen address %q: %w", text, err)
	}
	return nil
}
