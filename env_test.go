package main

import (
	"testing"

	"github.com/nikicat/secrets-dispatcher/internal/netns"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestNetnsVarClear(t *testing.T) {
	env := environ{"A=1", "SECRETS_DISPATCHER_NETNS=0:1", "B=2", "SECRETS_DISPATCHER_NETNSX=3"}
	assert.Equal(t, environ{"A=1", "B=2", "SECRETS_DISPATCHER_NETNSX=3"}, joinedNetnsVar.clear(env))
	assert.Len(t, env, 4, "clear leaves the environment alone")
}

func TestEnvironWithReplacesAnInheritedEntry(t *testing.T) {
	env := environ{"GH_TOKEN=real", "A=1", "GH_TOKEN=other"}
	assert.Equal(t, environ{"A=1", "GH_TOKEN=client"}, env.with(envVar("GH_TOKEN").entry("client")))
	assert.Len(t, env, 3, "with leaves the receiver alone")
}

func TestNetnsVarNamesOurs(t *testing.T) {
	ours, err := netns.SelfNet.ID()
	require.NoError(t, err)
	t.Setenv(string(joinedNetnsVar), joinedNetnsVar.entry(ours).value)
	assert.True(t, joinedNetnsVar.namesOurs())
	t.Setenv(string(joinedNetnsVar), "0:1")
	assert.False(t, joinedNetnsVar.namesOurs())
	t.Setenv(string(joinedNetnsVar), "")
	assert.False(t, joinedNetnsVar.namesOurs())
}
