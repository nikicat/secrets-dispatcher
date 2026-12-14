package main

import (
	"os"
	"slices"
	"strings"

	"github.com/nikicat/secrets-dispatcher/internal/netns"
)

// An environment variable's name.
type envVar string

const (
	httpsProxyVar envVar = "HTTPS_PROXY"
	sslCertDirVar envVar = "SSL_CERT_DIR"
	gitCAPathVar  envVar = "GIT_SSL_CAPATH"
	sessionBusVar envVar = "DBUS_SESSION_BUS_ADDRESS"
)

// A session bus address that no D-Bus library connects to. Unset, the variable
// would fall back to $XDG_RUNTIME_DIR/bus.
const noSessionBus = "disabled:"

// Names the namespace that the outer invocation joined (ADR 0022).
const joinedNetnsVar netnsVar = "SECRETS_DISPATCHER_NETNS"

// The proxy variables that run removes. It sets HTTPS_PROXY instead (ADR 0022).
var otherProxyVars = []envVar{"https_proxy", "HTTP_PROXY", "http_proxy", "ALL_PROXY", "all_proxy", "NO_PROXY", "no_proxy"}

// Returns the entry that sets the variable to the value.
func (v envVar) entry[S ~string](value S) envEntry { return envEntry{v, string(value)} }

func (v envVar) value() string { return os.Getenv(string(v)) }

// Checks whether the NAME=value entry sets the variable.
func (v envVar) sets(kv string) bool { return strings.HasPrefix(kv, string(v)+"=") }

// A variable that names a network namespace by its ID.
type netnsVar envVar

func (v netnsVar) entry(id netns.ID) envEntry { return envVar(v).entry(id.String()) }

// Checks whether the variable names this process's network namespace.
func (v netnsVar) namesOurs() bool {
	var named netns.ID
	if named.UnmarshalText([]byte(envVar(v).value())) != nil {
		return false
	}
	ours, err := netns.SelfNet.ID()
	return err == nil && ours == named
}

func (v netnsVar) clear(e environ) environ { return e.without(envVar(v)) }

// An entry that sets one variable.
type envEntry struct {
	name  envVar
	value string
}

func (e envEntry) String() string { return string(e.name) + "=" + e.value }

// An environment as exec takes it, one NAME=value entry each.
type environ []string

func currentEnviron() environ { return os.Environ() }

// Returns the environment with the entries in place of any that set the same
// variables, since getenv in Go and glibc reads the first.
func (e environ) with(entries ...envEntry) environ {
	for _, en := range entries {
		e = append(e.without(en.name), en.String())
	}
	return e
}

func (e environ) without(vars ...envVar) environ {
	return slices.DeleteFunc(slices.Clone(e), func(kv string) bool {
		return slices.ContainsFunc(vars, func(v envVar) bool { return v.sets(kv) })
	})
}
