package main

import (
	"os"
	"slices"
	"strings"
)

// An environment variable's name.
type envVar string

const (
	httpsProxyVar envVar = "HTTPS_PROXY"
	sslCertDirVar envVar = "SSL_CERT_DIR"
	gitCAPathVar  envVar = "GIT_SSL_CAPATH"
	// Names the namespace that the outer invocation joined (ADR 0022).
	joinedNetnsVar envVar = "SECRETS_DISPATCHER_NETNS"
)

// Returns the entry that sets the variable to the value.
func (v envVar) entry[S ~string](value S) string { return string(v) + "=" + string(value) }

func (v envVar) value() string { return os.Getenv(string(v)) }

// An environment as exec takes it, one NAME=value entry each.
type environ []string

func currentEnviron() environ { return os.Environ() }

func (e environ) with(entries ...string) environ { return append(slices.Clone(e), entries...) }

func (e environ) without(v envVar) environ {
	return slices.DeleteFunc(slices.Clone(e), func(kv string) bool { return strings.HasPrefix(kv, v.entry("")) })
}
