package httpproxy

import (
	"context"
	"log/slog"
	"net/http"

	"github.com/nikicat/secrets-dispatcher/internal/approval"
	"github.com/nikicat/secrets-dispatcher/internal/lazy"
)

// Returns each remote's handler, with the proxy for the APIs in cfg. The
// proxy's CAs and a remote's client secrets load at the remote's first request,
// and again at each request until they load. A backend that is not ready yet
// then delays the proxy, as it delays any call to it, and does not turn it off.
// A request that finds them unloaded gets 503.
func RemoteHandlers(cfg Config, remotes []approval.RemoteName) map[approval.RemoteName]http.Handler {
	proxy := lazy.New(func(ctx context.Context) (*Proxy, error) { return New(ctx, cfg) })
	handlers := map[approval.RemoteName]http.Handler{}
	for _, remote := range remotes {
		handlers[remote] = lazyHandler{remote, lazy.New(func(ctx context.Context) (http.Handler, error) {
			p, err := proxy.Get(ctx)
			if err != nil {
				return nil, err
			}
			return p.Handler(ctx, remote)
		})}
	}
	return handlers
}

// A remote's handler that loads at its first request.
type lazyHandler struct {
	remote  approval.RemoteName
	handler *lazy.Value[http.Handler]
}

func (h lazyHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	handler, err := h.handler.Get(r.Context())
	if err != nil {
		slog.Error("the HTTP proxy cannot load", "remote", h.remote, "error", err)
		http.Error(w, "the proxy cannot load its credentials: "+err.Error(), http.StatusServiceUnavailable)
		return
	}
	handler.ServeHTTP(w, r)
}
