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

// A proxy client's name on the command line.
type proxyClientArg approval.ClientName

func (a *proxyClientArg) UnmarshalText(text []byte) error {
	c, err := approval.ParseProxyClient(string(text))
	*a = proxyClientArg(c)
	return err
}

// Prints the client's secret for the API (ADR 0022).
func (c clientSecretCmd) Run(ctx context.Context) error {
	secret, err := withSecretService(func(ss httpproxy.Reader) (httpproxy.ClientSecret, error) {
		return httpproxy.ReadClientSecret(ctx, ss, c.id())
	})
	if err != nil {
		return err
	}
	fmt.Print(secret)
	return nil
}

func (c clientSecretCmd) id() httpproxy.ClientSecretID {
	return httpproxy.ClientSecretID{Client: approval.ClientName(c.Client), API: c.API}
}

// Calls f with the Secret Service on the session bus.
func withSecretService[T any](f func(httpproxy.Reader) (T, error)) (T, error) {
	conn, err := config.SessionBus{}.Connect()
	if err != nil {
		var zero T
		return zero, err
	}
	defer conn.Close()
	return f(secretservice.NewClient(conn))
}
