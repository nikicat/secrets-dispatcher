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
	Client approval.ProxyClientName `arg:"" help:"The client, such as remote:NAME or profile:NAME."`
	API    approval.HTTPAPIName     `arg:"" name:"api" help:"The API the secret is for."`
}

// Prints the client's secret for the API (ADR 0022).
func (c clientSecretCmd) Run(ctx context.Context) error {
	secret, err := readClientSecret(ctx, c.id())
	if err != nil {
		return err
	}
	fmt.Print(secret)
	return nil
}

func (c clientSecretCmd) id() httpproxy.ClientSecretID {
	return httpproxy.ClientSecretID{Client: c.Client, API: c.API}
}

// Reads the client secret from the Secret Service on the session bus.
func readClientSecret(ctx context.Context, id httpproxy.ClientSecretID) (httpproxy.ClientSecret, error) {
	conn, err := config.SessionBus{}.Connect()
	if err != nil {
		return "", err
	}
	defer conn.Close()
	return httpproxy.ReadClientSecret(ctx, secretservice.NewClient(conn), id)
}
