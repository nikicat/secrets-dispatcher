package api

import (
	"context"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"sync"
	"time"

	"github.com/nikicat/secrets-dispatcher/internal/apiclient"
	"github.com/nikicat/secrets-dispatcher/internal/approval"
	"github.com/nikicat/secrets-dispatcher/internal/config"
	"github.com/nikicat/secrets-dispatcher/internal/proxy"
	"github.com/nikicat/secrets-dispatcher/internal/sender"
	"github.com/nikicat/secrets-dispatcher/internal/websession"
)

// The HTTP server of the API and the web UI.
type Server struct {
	httpServer *http.Server
	handlers   *Handlers
	wsHandler  *WSHandler
	listener   net.Listener
	// Empty until ServeAPISocket runs.
	runtimeDir config.RuntimeDir
	channels   []servedChannel
	// The serve loops still running. Shutdown waits for them to exit.
	serving sync.WaitGroup
}

type ServerConfig struct {
	Addr    config.ListenAddr
	Manager *approval.Manager
	Auth    *Auth
	// The browser sessions (ADR 0025).
	Sessions *websession.Store
	// Reports a slow gpg.
	SlowCalls proxy.SlowCallNotifier
	// Reads the process chains of GPG sign requests' callers.
	Chains sender.ChainReader
	// How long browser clients wait before notifying of a new request. Zero
	// notifies at once.
	NotificationDelay time.Duration
}

// Creates an API server listening on cfg.Addr.
func NewServer(cfg ServerConfig, provider ClientProvider) (*Server, error) {
	handlers := NewHandlers(cfg, provider)
	wsHandler := NewWSHandler(cfg.Manager, provider, cfg.NotificationDelay)

	// Create listener first to catch address-in-use errors early
	listener, err := net.Listen("tcp", string(cfg.Addr))
	if err != nil {
		return nil, err
	}

	httpServer := &http.Server{
		Handler:     newRouter(handlers, wsHandler, gate{cfg.Auth, cfg.Sessions}),
		ConnContext: connContext,
	}

	return &Server{
		httpServer: httpServer,
		handlers:   handlers,
		wsHandler:  wsHandler,
		listener:   listener,
	}, nil
}

func newRouter(handlers *Handlers, ws *WSHandler, g gate) http.Handler {
	rootMux := http.NewServeMux()

	apiMux := http.NewServeMux()
	handlers.register(apiMux)
	apiMux.HandleFunc("GET "+apiclient.PathWS, ws.HandleWS)

	sessions := sessionHandlers{g, ws}
	sessionMux := http.NewServeMux()
	sessionMux.HandleFunc("GET "+apiclient.PathSessions, sessions.HandleList)
	sessionMux.HandleFunc("DELETE "+apiclient.PathSessions+"/{name}", sessions.HandleRevoke)

	rootMux.HandleFunc("POST "+apiclient.PathAuth, sessions.HandleLogin)
	rootMux.Handle(apiclient.PathSessions, g.masterOnly(sessionMux))
	rootMux.Handle(apiclient.PathSessions+"/", g.masterOnly(sessionMux))
	rootMux.Handle("/api/", g.middleware(apiMux))
	rootMux.Handle("/", NewSPAHandler())

	return rootMux
}

// Registers the API's routes that need auth on mux, all but the WebSocket.
func (h *Handlers) register(mux *http.ServeMux) {
	mux.HandleFunc("GET "+apiclient.PathStatus, h.HandleStatus)
	mux.HandleFunc("GET "+apiclient.PathPending, h.HandlePendingList)
	mux.HandleFunc("GET "+apiclient.PathLog, h.HandleLog)
	mux.HandleFunc("POST "+apiclient.PathGPGSign, h.HandleGPGSignRequest)
	mux.HandleFunc("GET "+apiclient.PathRules, h.HandleRuleList)
	mux.HandleFunc("POST "+apiclient.PathRules, h.HandleRuleCreate)
	mux.HandleFunc("DELETE "+apiclient.PathRules+"/{id}", h.HandleRuleDelete)
	for action, handle := range map[apiclient.Action]http.HandlerFunc{
		apiclient.ActionApprove:           h.HandleApprove,
		apiclient.ActionApproveAndAddRule: h.HandleApproveAndAddRule,
		apiclient.ActionDeny:              h.HandleDeny,
		apiclient.ActionCancel:            h.HandleCancel,
	} {
		mux.HandleFunc("POST "+apiclient.ActionPath("{id}", action), handle)
	}
}

// Opens the API socket in dir and serves the API on it in the background.
// Shutdown closes it.
func (s *Server) ServeAPISocket(dir config.RuntimeDir) error {
	unixListener, err := dir.APISocket().ListenPrivate()
	if err != nil {
		return err
	}
	s.runtimeDir = dir
	s.serveInBackground(s.httpServer, unixListener, "Unix socket server error")
	return nil
}

// Serves srv on listener in the background until Shutdown, and logs any
// failure other than shutdown.
func (s *Server) serveInBackground(srv *http.Server, listener net.Listener, failure string, logArgs ...any) {
	s.serving.Go(func() {
		if err := srv.Serve(listener); !errors.Is(err, http.ErrServerClosed) {
			slog.Error(failure, append(logArgs, "error", err)...)
		}
	})
}

// Begins serving HTTP requests in the background.
func (s *Server) Start() error {
	s.serveInBackground(s.httpServer, s.listener, "HTTP server error")
	return nil
}

// Returns the address that the server listens on.
func (s *Server) Addr() config.ListenAddr {
	return config.ListenAddr(s.listener.Addr().String())
}

// Gracefully shuts down the server, the remotes' sockets and the profiles'
// namespaces, and returns once their serve loops have exited. Errors when ctx
// ends before the requests in flight finish.
func (s *Server) Shutdown(ctx context.Context) error {
	var errs []error
	for _, ch := range s.channels {
		errs = append(errs, ch.server.Shutdown(ctx))
	}
	errs = append(errs, s.httpServer.Shutdown(ctx))
	s.serving.Wait()
	for _, ch := range s.channels {
		errs = append(errs, ch.Close())
	}
	return errors.Join(errs...)
}

// Returns the handler that broadcasts events to WebSocket clients.
func (s *Server) WSHandler() *WSHandler {
	return s.wsHandler
}
