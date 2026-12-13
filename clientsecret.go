package main

import (
	"context"
	"fmt"

	"github.com/nikicat/secrets-dispatcher/internal/approval"
	"github.com/nikicat/secrets-dispatcher/internal/config"
	"github.com/nikicat/secrets-dispatcher/internal/httpproxy"
	"github.com/nikicat/secrets-dispatcher/internal/secretservice"
)

type clientSecretCmd struct {
	Client proxyClientArg       `arg:"" help:"The client, such as remote:NAME or profile:NAME."`
	API    approval.HTTPAPIName `arg:"" name:"api" help:"The API the secret is for."`
}

// A proxy client named on the command line.
type proxyClientArg struct{ approval.ProxyClient }

func (a *proxyClientArg) UnmarshalText(text []byte) (err error) {
	a.ProxyClient, err = approval.ParseProxyClient(string(text))
	return err
}

// Prints the client's secret for the API, read from the Secret Service, so
// that a tool outside this repository never names the item (ADR 0022).
func (c clientSecretCmd) Run(ctx context.Context) error {
	return withSecretService(func(ss httpproxy.Reader) error {
		secret, err := httpproxy.ReadClientSecret(ctx, ss, c.Client.Client(), c.API)
		if err != nil {
			return fmt.Errorf("the client secret of %s for %s: %w", c.Client.Client(), c.API, err)
		}
		fmt.Print(secret)
		return nil
	})
}

// Calls f with the Secret Service on the session bus.
func withSecretService(f func(httpproxy.Reader) error) error {
	conn, err := config.SessionBus{}.Connect()
	if err != nil {
		return err
	}
	defer conn.Close()
	return f(secretservice.NewClient(conn))
}
