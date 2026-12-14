package main

import (
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/nikicat/secrets-dispatcher/internal/approval"
	"github.com/nikicat/secrets-dispatcher/internal/httpproxy"
)

// The command that the daemon's log tells the user to run parses back into
// the same client secret.
func TestClientSecretReadArgsRoundTrip(t *testing.T) {
	for _, client := range []approval.ProxyClientName{approval.RemoteName("alice-laptop").Client(), approval.ProfileName("work").Client()} {
		id := httpproxy.ClientSecretID{Client: client, API: "github"}
		c, cmd := parse(t, id.ReadArgs()...)
		assert.Equal(t, id.ReadArgs()[0]+" <client> <api>", cmd)
		assert.Equal(t, id, c.ClientSecret.id())
	}
}
