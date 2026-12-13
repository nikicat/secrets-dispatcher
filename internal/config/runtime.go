package config

import (
	"errors"
	"os"
	"path/filepath"

	"github.com/nikicat/secrets-dispatcher/internal/approval"
	"github.com/nikicat/secrets-dispatcher/internal/certdir"
	"github.com/nikicat/secrets-dispatcher/internal/netns"
	"github.com/nikicat/secrets-dispatcher/internal/unixsock"
)

// The per-user directory under $XDG_RUNTIME_DIR that holds the daemon's
// sockets and the other files that must not outlive the login session.
type RuntimeDir string

// $XDG_RUNTIME_DIR as a systemd user unit writes it: %t, for systemd to expand.
const SystemdRuntimeRoot unixsock.Dir = "%t"

// The runtime directory as a systemd user unit writes it.
var SystemdRuntimeDir = RuntimeDir(SystemdRuntimeRoot.Sub(appName))

// Reports that the current user has no runtime directory for the daemon's
// sockets.
var ErrNoRuntimeDir = errors.New("XDG_RUNTIME_DIR is not set to an absolute path")

// The file names in the runtime directory, sockets without their extension.
const (
	apiSocketName         = "api"
	sshAgentSocketName    = "ssh-agent"
	clientSocketsName     = "sockets"
	remoteSocketsName     = "remote"
	remoteProxiesName     = "http-proxy"
	profilesName          = "profile"
	backendBusSocketName  = "backend-bus"
	keyringControlDirName = "keyring"
	trialConfigName       = "try-config.yaml"
)

// Returns the runtime directory of the current user. Errors with
// ErrNoRuntimeDir when XDG_RUNTIME_DIR is unset or not absolute. The XDG base
// directory spec gives this directory no fallback under the home directory.
func LookupRuntimeDir() (RuntimeDir, error) {
	base := os.Getenv("XDG_RUNTIME_DIR")
	if !filepath.IsAbs(base) {
		return "", ErrNoRuntimeDir
	}
	return RuntimeDir(filepath.Join(base, appName)), nil
}

// Returns the socket where the daemon serves its API to clients of the same
// user, such as the gpg-sign thin client.
func (d RuntimeDir) APISocket() unixsock.Path { return d.dir().Socket(apiSocketName) }

// Returns the default socket of the SSH agent proxy.
func (d RuntimeDir) SSHAgentSocket() unixsock.Path { return d.dir().Socket(sshAgentSocketName) }

// Returns the default directory of per-client D-Bus sockets.
func (d RuntimeDir) ClientSockets() unixsock.Dir { return d.dir().Sub(clientSocketsName) }

// Returns the downstream that gives each remote client its own socket in
// d.ClientSockets(), so that the socket identifies the client (ADR 0003).
func (d RuntimeDir) ClientsDownstream() BusConfig {
	return BusConfig{Bus: Sockets{Dir: d.ClientSockets()}}
}

// Returns the topology that serves remote clients from the session bus: what a
// remote install sets up, and what an unset upstream or downstream defaults to.
func (d RuntimeDir) RemoteTopology() TopologyConfig {
	return TopologyConfig{Upstream: SessionUpstream(), Downstream: []BusConfig{d.ClientsDownstream()}}
}

// Returns the signing socket the daemon serves for the named remote (ADR 0011).
func (d RuntimeDir) RemoteSocket(name approval.RemoteName) unixsock.Path {
	return d.remoteSocket(remoteSocketsName, name)
}

// Returns the HTTP proxy socket the daemon serves for the named remote (ADR
// 0014).
func (d RuntimeDir) RemoteProxySocket(name approval.RemoteName) unixsock.Path {
	return d.remoteSocket(remoteProxiesName, name)
}

// Returns the named profile's directory.
func (d RuntimeDir) Profile(name approval.ProfileName) ProfileDir {
	return ProfileDir(filepath.Join(string(d), profilesName, string(name)))
}

// A local profile's directory in the runtime directory (ADR 0022).
type ProfileDir string

// Returns the directory of the files that a tool passes to nsenter to join
// the profile's namespace.
func (p ProfileDir) Namespace() netns.Dir { return netns.Dir(p) }

// Returns the directory of the proxy's CAs that `run` writes for the profile.
func (p ProfileDir) CADir() certdir.Dir { return certdir.Dir(filepath.Join(string(p), "certs")) }

// Returns the named remote's socket in the subdirectory sub.
func (d RuntimeDir) remoteSocket(sub string, name approval.RemoteName) unixsock.Path {
	return d.dir().Sub(sub).Socket(string(name))
}

// Returns the socket of the private D-Bus that the backend keyring runs on.
func (d RuntimeDir) BackendBusSocket() unixsock.Path { return d.dir().Socket(backendBusSocketName) }

// Returns the control directory of the gnome-keyring backend.
func (d RuntimeDir) KeyringControlDir() unixsock.Dir { return d.dir().Sub(keyringControlDirName) }

// Returns the throwaway config of `secrets-dispatcher try`. Only the owner may
// read it.
func (d RuntimeDir) TrialConfig() File {
	return File{path: filepath.Join(string(d), trialConfigName), private: true}
}

func (d RuntimeDir) dir() unixsock.Dir { return unixsock.Dir(d) }
