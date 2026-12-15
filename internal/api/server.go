package api

import (
	"context"
	"crypto/tls"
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
	"github.com/nikicat/secrets-dispatcher/internal/push"
	"github.com/nikicat/secrets-dispatcher/internal/sender"
	"github.com/nikicat/secrets-dispatcher/internal/websession"
)

// The HTTP server of the API and the web UI.
type Server struct {
	httpServer *http.Server
	handlers   *Handlers
	wsHandler  *WSHandler
	listener   net.Listener
	https      *httpsServer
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
	HTTPS             *config.HTTPSConfig
	// The public half of the key that signs Web Push messages (ADR 0025).
	PushKey push.PublicKey
}

// Timeouts of the HTTPS server, which faces other hosts. Neither cuts a
// hijacked WebSocket.
const (
	// Stops a peer holding a connection open with headers it never finishes.
	httpsReadHeaderTimeout = 10 * time.Second
	// Frees keep-alive connections that browsers leave open.
	httpsIdleTimeout = 2 * time.Minute
)

type httpsServer struct {
	server   *http.Server
	listener net.Listener
	url      apiclient.BaseURL
}

// Creates an API server listening on cfg.Addr, and over HTTPS on
// cfg.HTTPS.Listen when cfg.HTTPS is set.
func NewServer(cfg ServerConfig, provider ClientProvider) (*Server, error) {
	// Create listeners first to catch address-in-use errors early
	listener, err := net.Listen("tcp", string(cfg.Addr))
	if err != nil {
		return nil, err
	}
	var httpsListener net.Listener
	var httpsURL apiclient.BaseURL
	if cfg.HTTPS != nil {
		if httpsListener, httpsURL, err = listenHTTPS(*cfg.HTTPS); err != nil {
			listener.Close()
			return nil, err
		}
	}

	handlers := NewHandlers(cfg, provider, httpsURL)
	wsHandler := NewWSHandler(cfg.Manager, provider, cfg.NotificationDelay)
	r := routes{handlers, sessionHandlers{gate{cfg.Auth, cfg.Sessions}, wsHandler}}
	var https *httpsServer
	if httpsListener != nil {
		https = &httpsServer{
			server: &http.Server{
				Handler:           r.browser(),
				ReadHeaderTimeout: httpsReadHeaderTimeout,
				IdleTimeout:       httpsIdleTimeout,
			},
			listener: httpsListener,
			url:      httpsURL,
		}
	}

	return &Server{
		httpServer: &http.Server{
			Handler:     r.local(),
			ConnContext: connContext,
		},
		handlers:  handlers,
		wsHandler: wsHandler,
		listener:  listener,
		https:     https,
	}, nil
}

// Listens over TLS on the address that cfg names, and returns the listener
// with the root URL of the web UI on it.
func listenHTTPS(cfg config.HTTPSConfig) (net.Listener, apiclient.BaseURL, error) {
	cert, err := cfg.LoadCert()
	if err != nil {
		return nil, "", err
	}
	listener, err := net.Listen("tcp", string(cfg.Listen))
	if err != nil {
		return nil, "", err
	}
	_, port, _ := net.SplitHostPort(listener.Addr().String())
	url := apiclient.BaseURL("https://" + net.JoinHostPort(cert.Host, port))
	return tls.NewListener(listener, &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{cert.TLS}}), url, nil
}

type routes struct {
	handlers *Handlers
	sessions sessionHandlers
}

// Returns the router of the local listener: the browser routes, and the ones
// that local clients and the master token use.
func (r routes) local() http.Handler {
	root, api := r.browserMuxes()
	r.handlers.registerSigning(api)
	r.sessions.registerMaster(root)
	return root
}

// Returns the router of the HTTPS listener: the browser routes only, so other
// hosts reach no route that a browser does not use (ADR 0025).
func (r routes) browser() http.Handler {
	root, _ := r.browserMuxes()
	return root
}

// Returns the root mux with login, the web UI and the API behind the gate, and
// the API's mux, which holds the routes that browsers use.
func (r routes) browserMuxes() (root, api *http.ServeMux) {
	root, api = http.NewServeMux(), http.NewServeMux()
	r.handlers.registerBrowser(api)
	api.HandleFunc("GET "+apiclient.PathWS, r.sessions.ws.HandleWS)
	r.sessions.registerLogin(root)
	root.Handle("/api/", r.sessions.middleware(api))
	root.Handle("/", NewSPAHandler())
	return root, api
}

// Registers the signing request that the local thin client sends (ADR 0008).
func (h *Handlers) registerSigning(mux *http.ServeMux) {
	mux.HandleFunc("POST "+apiclient.PathGPGSign, h.HandleGPGSignRequest)
}

// Registers the API's routes that browsers use, all but the WebSocket.
func (h *Handlers) registerBrowser(mux *http.ServeMux) {
	mux.HandleFunc("GET "+apiclient.PathStatus, h.HandleStatus)
	mux.HandleFunc("GET "+apiclient.PathPending, h.HandlePendingList)
	mux.HandleFunc("GET "+apiclient.PathLog, h.HandleLog)
	mux.HandleFunc("GET "+apiclient.PathRules, h.HandleRuleList)
	mux.HandleFunc("POST "+apiclient.PathRules, h.HandleRuleCreate)
	mux.HandleFunc("DELETE "+apiclient.PathRules+"/{id}", h.HandleRuleDelete)
	mux.HandleFunc("PUT "+apiclient.PathPush, h.HandlePushSubscribe)
	mux.HandleFunc("DELETE "+apiclient.PathPush, h.HandlePushUnsubscribe)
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

// Begins serving HTTP requests in the background, and HTTPS ones when the
// server has an HTTPS listener.
func (s *Server) Start() error {
	s.serveInBackground(s.httpServer, s.listener, "HTTP server error")
	if s.https != nil {
		s.serveInBackground(s.https.server, s.https.listener, "HTTPS server error")
	}
	return nil
}

// Returns the address that the server listens on.
func (s *Server) Addr() config.ListenAddr {
	return config.ListenAddr(s.listener.Addr().String())
}

// Returns the root URL of the web UI on the HTTPS listener, and false when the
// server has none.
func (s *Server) HTTPSURL() (apiclient.BaseURL, bool) {
	if s.https == nil {
		return "", false
	}
	return s.https.url, true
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
	if s.https != nil {
		errs = append(errs, s.https.server.Shutdown(ctx))
	}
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
