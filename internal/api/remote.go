package api

import (
	"fmt"
	"io"
	"net"
	"net/http"

	"github.com/nikicat/secrets-dispatcher/internal/approval"
	"github.com/nikicat/secrets-dispatcher/internal/gpgsign"
	"github.com/nikicat/secrets-dispatcher/internal/httpproxy"
	"github.com/nikicat/secrets-dispatcher/internal/netns"
	"github.com/nikicat/secrets-dispatcher/internal/unixsock"
)

// Opens the named remote's signing socket in the server's runtime directory.
// The socket identifies the remote (ADR 0011), so it takes no token and serves
// only gpgsign.RemoteSignPath. Errors as serveRemoteSocket does.
func (s *Server) ServeRemote(name approval.RemoteName) (unixsock.Path, error) {
	sender := approval.SenderInfo{Client: name.Client()}
	mux := http.NewServeMux()
	mux.HandleFunc(gpgsign.RemoteSignPath, func(w http.ResponseWriter, r *http.Request) {
		s.handlers.signer.serve(w, r, sender)
	})
	return s.serveRemoteSocket(remoteSocket{name, s.runtimeDir.RemoteSocket(name)}, mux, "remote socket server error")
}

// The credential proxy (ADR 0014, ADR 0022).
type HTTPProxy interface {
	Handler(httpproxy.Channel) http.Handler
}

// Opens the named remote's HTTP proxy socket (ADR 0014), which serves px.
// Errors as serveRemoteSocket does.
func (s *Server) ServeRemoteProxy(name approval.RemoteName, px HTTPProxy) (unixsock.Path, error) {
	h := px.Handler(httpproxy.RemoteChannel(name))
	return s.serveRemoteSocket(remoteSocket{name, s.runtimeDir.RemoteProxySocket(name)}, h, "remote HTTP proxy socket server error")
}

// Serves h on the remote's socket, and returns its path. Errors as
// serveChannel does.
func (s *Server) serveRemoteSocket(ch remoteSocket, h http.Handler, failure string) (unixsock.Path, error) {
	if err := s.serveChannel(ch, h, failure); err != nil {
		return "", err
	}
	return ch.path, nil
}

// Serves px on the loopback of a new network namespace for the named profile,
// and returns the directory that holds the namespace's files (ADR 0022).
// Errors as serveChannel does.
func (s *Server) ServeProfileProxy(name approval.ProfileName, px HTTPProxy) (netns.Dir, error) {
	ch := &profileNamespace{proxied: httpproxy.ProfileChannel(name), dir: s.runtimeDir.Profile(name).Namespace()}
	if err := s.serveChannel(ch, px.Handler(ch.proxied), "profile HTTP proxy server error"); err != nil {
		return "", err
	}
	return ch.dir, nil
}

// A place where the server serves one client. The place identifies the client
// (ADR 0011, ADR 0022).
type channel interface {
	client() approval.ClientName
	listen() (net.Listener, error)
	// Releases what listen made besides the listener, which its server closes.
	io.Closer
}

type remoteSocket struct {
	name approval.RemoteName
	path unixsock.Path
}

func (r remoteSocket) client() approval.ClientName { return r.name.Client() }

func (r remoteSocket) listen() (net.Listener, error) { return r.path.ListenPrivate() }

func (remoteSocket) Close() error { return nil }

type profileNamespace struct {
	proxied httpproxy.Channel
	dir     netns.Dir
	// Set by listen.
	ns *netns.Namespace
}

func (p *profileNamespace) client() approval.ClientName { return p.proxied.Client() }

func (p *profileNamespace) listen() (net.Listener, error) {
	ns, err := netns.Create()
	if err != nil {
		return nil, err
	}
	if err := ns.Link(p.dir); err != nil {
		ns.Listener.Close() //nolint:errcheck // the link error is the one to report
		ns.Close()          //nolint:errcheck // the link error is the one to report
		return nil, err
	}
	p.ns = ns
	return ns.Listener, nil
}

func (p *profileNamespace) Close() error {
	if p.ns == nil {
		return nil
	}
	return p.ns.Close()
}

type servedChannel struct {
	channel
	server *http.Server
}

// Serves h on the channel's listener until Shutdown. The failure is the log
// message of a serve error. Errors when the server has no API socket, or the
// listener does not open.
func (s *Server) serveChannel(ch channel, h http.Handler, failure string) error {
	if s.runtimeDir == "" {
		return fmt.Errorf("%s: the API server has no API socket", ch.client())
	}
	listener, err := ch.listen()
	if err != nil {
		return fmt.Errorf("%s: %w", ch.client(), err)
	}
	srv := &http.Server{Handler: h}
	s.serveInBackground(srv, listener, failure, "client", ch.client())
	s.channels = append(s.channels, servedChannel{ch, srv})
	return nil
}
