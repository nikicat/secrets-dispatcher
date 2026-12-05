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
	"github.com/nikicat/secrets-dispatcher/internal/config"
	"github.com/nikicat/secrets-dispatcher/internal/sender"
)

// The HTTP server of the API and the web UI.
type Server struct {
	httpServer *http.Server
	handlers   *Handlers
	wsHandler  *WSHandler
	listener   net.Listener
	// The directory that holds the API socket. It is empty until ServeAPISocket
	// runs, and ServeRemote opens the remote sockets in it.
	runtimeDir config.RuntimeDir
	// The remote sockets ServeRemote opened. Shutdown closes them under its deadline.
	remotes []*RemoteServer
	// The serve loops still running. Shutdown waits for them to exit.
	serving sync.WaitGroup
}

type ServerConfig struct {
	Addr     config.ListenAddr
	Resolver *Resolver
	Auth     *Auth
	// Reads the process chains of GPG sign requests' callers.
	Chains sender.ChainReader
	// How long browser clients wait before notifying of a new request. Zero
	// notifies at once.
	NotificationDelay time.Duration
	// True if the test-only endpoints are served. False otherwise.
	TestMode bool
}

// Creates an API server listening on cfg.Addr.
func NewServer(cfg ServerConfig, provider ClientProvider) (*Server, error) {
	handlers := NewHandlers(cfg, provider)
	wsHandler := NewWSHandler(cfg.Resolver.Manager, provider, cfg.Auth, cfg.NotificationDelay)

	// Create listener first to catch address-in-use errors early
	listener, err := net.Listen("tcp", string(cfg.Addr))
	if err != nil {
		return nil, err
	}

	httpServer := &http.Server{
		Handler:     newRouter(handlers, wsHandler, cfg.Auth),
		ConnContext: connContext,
	}

	return &Server{
		httpServer: httpServer,
		handlers:   handlers,
		wsHandler:  wsHandler,
		listener:   listener,
	}, nil
}

func newRouter(handlers *Handlers, ws *WSHandler, auth *Auth) http.Handler {
	rootMux := http.NewServeMux()

	apiMux := http.NewServeMux()
	handlers.register(apiMux)
	apiMux.HandleFunc("GET "+apiclient.PathWS, ws.HandleWS)

	rootMux.HandleFunc("POST "+apiclient.PathAuth, handlers.HandleAuth)
	rootMux.Handle("/api/", auth.Middleware(apiMux))
	rootMux.Handle("/", NewSPAHandler())

	return rootMux
}

// Registers the API's routes that need auth on mux, all but the WebSocket.
func (h *Handlers) register(mux *http.ServeMux) {
	mux.HandleFunc("GET "+apiclient.PathStatus, h.HandleStatus)
	mux.HandleFunc("GET "+apiclient.PathPending, h.HandlePendingList)
	mux.HandleFunc("GET "+apiclient.PathLog, h.HandleLog)
	mux.HandleFunc("POST "+apiclient.PathTestHistory, h.HandleTestInjectHistory)
	mux.HandleFunc("POST "+apiclient.PathGPGSign, h.HandleGPGSignRequest)
	mux.HandleFunc("GET "+apiclient.PathAutoApprove, h.HandleAutoApproveList)
	mux.HandleFunc("POST "+apiclient.PathAutoApprove, h.HandleAutoApproveCreate)
	mux.HandleFunc("DELETE "+apiclient.PathAutoApprove+"/{id}", h.HandleAutoApproveDelete)
	for action, handle := range map[apiclient.Action]http.HandlerFunc{
		apiclient.ActionApprove:               h.HandleApprove,
		apiclient.ActionApproveAndAutoApprove: h.HandleApproveAndAutoApprove,
		apiclient.ActionDeny:                  h.HandleDeny,
		apiclient.ActionCancel:                h.HandleCancel,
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

// Gracefully shuts down the server and its remote sockets, and returns once
// their serve loops have exited. Errors when ctx ends before the requests in
// flight finish.
func (s *Server) Shutdown(ctx context.Context) error {
	var errs []error
	for _, rs := range s.remotes {
		errs = append(errs, rs.httpServer.Shutdown(ctx))
	}
	errs = append(errs, s.httpServer.Shutdown(ctx))
	s.serving.Wait()
	return errors.Join(errs...)
}

// Returns the handler that broadcasts events to WebSocket clients.
func (s *Server) WSHandler() *WSHandler {
	return s.wsHandler
}
