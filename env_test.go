package main

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestEnvironWithout(t *testing.T) {
	env := environ{"A=1", "SECRETS_DISPATCHER_NETNS=0:1", "B=2", "SECRETS_DISPATCHER_NETNSX=3"}
	assert.Equal(t, environ{"A=1", "B=2", "SECRETS_DISPATCHER_NETNSX=3"}, env.without(joinedNetnsVar))
	assert.Len(t, env, 4, "without leaves the receiver alone")
}

func TestEnvironWithReplacesAnInheritedEntry(t *testing.T) {
	env := environ{"GH_TOKEN=real", "A=1", "GH_TOKEN=other"}
	assert.Equal(t, environ{"A=1", "GH_TOKEN=client"}, env.with(envVar("GH_TOKEN").entry("client")))
	assert.Len(t, env, 3, "with leaves the receiver alone")
}
