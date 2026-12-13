package httpproxy

import (
	"context"
	"log/slog"
	"net/http"

	"github.com/nikicat/secrets-dispatcher/internal/approval"
	"github.com/nikicat/secrets-dispatcher/internal/lazy"
)

// The HTTP proxy of the configured APIs. Its CAs load at the first request to
// any remote's socket, so that a backend missing at start behaves like one
// that goes away later (ADR 0014).
type LazyProxy struct {
	proxy *lazy.Value[*Proxy]
}

func NewLazy(cfg Config) LazyProxy {
	return LazyProxy{lazy.New(func(ctx context.Context) (*Proxy, error) { return New(ctx, cfg) })}
}

// Returns the handler of the given remote's proxy socket. The handler loads
// the remote's client secrets at its first request, and answers 503 until they
// and the proxy's CAs load (ADR 0014).
func (p LazyProxy) Handler(remote approval.RemoteName) http.Handler {
	return lazyHandler{remote, lazy.New(func(ctx context.Context) (http.Handler, error) {
		proxy, err := p.proxy.Get(ctx)
		if err != nil {
			return nil, err
		}
		return proxy.Handler(ctx, remote)
	})}
}

var unloaded = refusal{status: http.StatusServiceUnavailable, reason: "the proxy's credentials are not loaded"}

type lazyHandler struct {
	remote  approval.RemoteName
	handler *lazy.Value[http.Handler]
}

func (h lazyHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	handler, err := h.handler.Get(r.Context())
	if err != nil {
		slog.Error("the HTTP proxy cannot load", "remote", h.remote, "error", err)
		http.Error(w, unloaded.text(), unloaded.status)
		return
	}
	handler.ServeHTTP(w, r)
}
