package api

import (
	"fmt"
	"log/slog"
	"net/http"

	"github.com/nikicat/secrets-dispatcher/internal/approval"
	"github.com/nikicat/secrets-dispatcher/internal/config"
	"github.com/nikicat/secrets-dispatcher/internal/gpgsign"
	"github.com/nikicat/secrets-dispatcher/internal/unixsock"
)

// One remote's signing handler. The socket identifies the remote (ADR 0011), so
// it takes no token and serves only gpgsign.RemoteSignPath.
type remoteSigner struct {
	name     approval.RemoteName
	handlers *Handlers
}

// Opens the named remote's signing socket in the server's runtime directory.
// Errors as serveRemoteSocket does.
func (s *Server) ServeRemote(name approval.RemoteName) (unixsock.Path, error) {
	rs := &remoteSigner{name: name, handlers: s.handlers}
	mux := http.NewServeMux()
	mux.HandleFunc(gpgsign.RemoteSignPath, rs.handleSign)
	return s.serveRemoteSocket(name, config.RuntimeDir.RemoteSocket, mux, "remote socket server error")
}

// Answers the remote's gpg-sign request with its resolution. A dropped
// connection cancels the request.
func (rs *remoteSigner) handleSign(w http.ResponseWriter, r *http.Request) {
	sign, ok := decodeSignRequest(w, r)
	if !ok {
		return
	}

	req := approval.GPGSignRequest{Sign: sign, Sender: approval.SenderInfo{Client: rs.name.Client()}}
	resolved := rs.handlers.resolver.Manager.Await(r.Context(), req.Info())
	slog.Info("remote gpg sign request resolved",
		"request_id", resolved.Request.ID, "remote", rs.name, "resolution", resolved.Resolution, req.LogAttrs())
	writeJSON(w, gpgsign.OutcomeOf(resolved))
}

// Opens the named remote's HTTP proxy socket (ADR 0014), which serves h.
// Errors as serveRemoteSocket does.
func (s *Server) ServeRemoteProxy(name approval.RemoteName, h http.Handler) (unixsock.Path, error) {
	return s.serveRemoteSocket(name, config.RuntimeDir.RemoteProxySocket, h, "remote HTTP proxy socket server error")
}

// Serves h on the named remote's socket, at the path that the socket function
// gives in the runtime directory, and returns that path. The failure is the log
// message of a serve error. Errors when the server has no API socket.
func (s *Server) serveRemoteSocket(name approval.RemoteName, socket func(config.RuntimeDir, approval.RemoteName) unixsock.Path, h http.Handler, failure string) (unixsock.Path, error) {
	if s.runtimeDir == "" {
		return "", fmt.Errorf("remote %s: the API server has no API socket", name)
	}
	path := socket(s.runtimeDir, name)
	listener, err := path.ListenPrivate()
	if err != nil {
		return "", fmt.Errorf("remote %s: %w", name, err)
	}
	srv := &http.Server{Handler: h}
	s.serveInBackground(srv, listener, failure, "remote", name)
	s.remotes = append(s.remotes, srv)
	return path, nil
}
