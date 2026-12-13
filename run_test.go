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

func TestEnvironWithout(t *testing.T) {
	env := environ{"A=1", joinedNetnsVar.entry("0:1"), "B=2", "SECRETS_DISPATCHER_NETNSX=3"}
	assert.Equal(t, environ{"A=1", "B=2", "SECRETS_DISPATCHER_NETNSX=3"}, env.without(joinedNetnsVar))
	assert.Len(t, env, 4, "without leaves the receiver alone")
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
