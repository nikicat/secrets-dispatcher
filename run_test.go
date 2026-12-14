package main

import (
	"testing"

	"github.com/nikicat/secrets-dispatcher/internal/approval"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestRunArgvDropsTheSeparator(t *testing.T) {
	assert.Equal(t, []string{"gh", "pr", "list"}, runCmd{Command: []string{"--", "gh", "pr", "list"}}.argv())
	assert.Equal(t, []string{"gh", "--", "x"}, runCmd{Command: []string{"gh", "--", "x"}}.argv())
}

func TestToolEnvironDropsOtherProxyVars(t *testing.T) {
	inherited := environ{"PATH=/bin", "https_proxy=http://a", "ALL_PROXY=socks5://b", "NO_PROXY=api.github.com", "no_proxy=*", "HTTPS_PROXY=http://c"}
	assert.Equal(t, environ{"PATH=/bin", "HTTPS_PROXY=http://127.0.0.1:1"}, toolEnviron(inherited, httpsProxyVar.entry("http://127.0.0.1:1")).without(sessionBusVar))
}

func TestToolEnvironHidesTheSessionBus(t *testing.T) {
	hidden := environ{"DBUS_SESSION_BUS_ADDRESS=disabled:"}
	assert.Equal(t, hidden, toolEnviron(environ{"DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/1000/bus"}))
	assert.Equal(t, hidden, toolEnviron(nil))
}

func TestRunParsesSecretEnv(t *testing.T) {
	var c commandLine
	parser, err := newParser(&c)
	require.NoError(t, err)
	_, err = parser.Parse([]string{"run", "--profile", "work", "--secret-env", "GH_TOKEN=github", "--", "gh", "api", "user"})
	require.NoError(t, err)
	assert.Equal(t, map[envVar]approval.HTTPAPIName{"GH_TOKEN": "github"}, c.Run.SecretEnv)
	assert.Equal(t, []string{"gh", "api", "user"}, c.Run.argv())
}
