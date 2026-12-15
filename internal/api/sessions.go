package api

import (
	"context"
	"errors"
	"log/slog"
	"net/http"

	"github.com/nikicat/secrets-dispatcher/internal/apiclient"
	"github.com/nikicat/secrets-dispatcher/internal/approval"
	"github.com/nikicat/secrets-dispatcher/internal/config"
	"github.com/nikicat/secrets-dispatcher/internal/push"
	"github.com/nikicat/secrets-dispatcher/internal/websession"
)

// Tells who sent an API request: a browser by its session's cookie, or the CLI
// by the master token (ADR 0006, ADR 0025).
type gate struct {
	auth     *Auth
	sessions *websession.Store
}

// The cookie that names a browser's session (ADR 0025).
const sessionCookieName = "session"

// Sets the cookie that names a browser's session, HttpOnly and SameSite=Strict
// (ADR 0006), and Secure when the request came over HTTPS (ADR 0025).
func setSessionCookie(w http.ResponseWriter, r *http.Request, cookie websession.Cookie) {
	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookieName,
		Value:    string(cookie),
		Path:     "/",
		HttpOnly: true,
		Secure:   r.TLS != nil,
		SameSite: http.SameSiteStrictMode,
	})
}

// Returns the session cookie that the request carries, if any.
func sessionCookieOf(r *http.Request) (websession.Cookie, bool) {
	cookie, err := r.Cookie(sessionCookieName)
	if err != nil {
		return "", false
	}
	return websession.Cookie(cookie.Value), true
}

// Who sent a request that the gate let through: a browser by its session's
// cookie, or the CLI by the master token.
type caller interface {
	user() approval.User
	// Returns the attributes that name the caller's session in a log line.
	logAttrs() []slog.Attr
	// Reports whether the credential still lets the caller in, without counting
	// as a use of its session.
	live(ctx context.Context) (bool, error)
	// Sets the push subscription of the caller's session. Errors with
	// errNotABrowser for the CLI, and with websession.ErrNoSession when the
	// session has ended.
	setPushSubscription(ctx context.Context, sub push.Subscription) error
	// Deletes the push subscription of the caller's session. Errors with
	// errNotABrowser for the CLI.
	deletePushSubscription(ctx context.Context) error
}

// The CLI has no session, so it has no push subscription.
var errNotABrowser = errors.New("only a browser session has a push subscription")

type browserCaller struct {
	sessions *websession.Store
	name     approval.SessionName
	cookie   websession.Cookie
}

type cliCaller struct{}

func (b browserCaller) user() approval.User { return b.name }
func (cliCaller) user() approval.User       { return approval.SurfaceCLI }

func (b browserCaller) logAttrs() []slog.Attr { return []slog.Attr{b.name.LogAttr()} }
func (cliCaller) logAttrs() []slog.Attr       { return nil }

func (b browserCaller) live(ctx context.Context) (bool, error) {
	return b.sessions.Live(ctx, b.cookie)
}
func (cliCaller) live(context.Context) (bool, error) { return true, nil }

func (b browserCaller) setPushSubscription(ctx context.Context, sub push.Subscription) error {
	return b.sessions.SetPushSubscription(ctx, b.cookie, sub)
}
func (cliCaller) setPushSubscription(context.Context, push.Subscription) error {
	return errNotABrowser
}

func (b browserCaller) deletePushSubscription(ctx context.Context) error {
	return b.sessions.DeletePushSubscription(ctx, b.cookie)
}
func (cliCaller) deletePushSubscription(context.Context) error { return errNotABrowser }

type callerKey struct{}

// Returns the caller of a request that the gate let through.
func callerOf(r *http.Request) caller { return r.Context().Value(callerKey{}).(caller) }

// Returns a copy of the request that carries the given caller, for callerOf to
// return.
func withCaller(r *http.Request, c caller) *http.Request {
	return r.WithContext(context.WithValue(r.Context(), callerKey{}, c))
}

// Returns the caller that r carries: the session that its cookie names, or the
// CLI when it carries the master token. Errors with errSessionStore when the
// session store fails, and as checkBearer does when r carries neither.
func (g gate) caller(r *http.Request) (caller, error) {
	if cookie, ok := sessionCookieOf(r); ok {
		name, err := g.sessions.Lookup(r.Context(), cookie)
		if err == nil {
			return browserCaller{g.sessions, name, cookie}, nil
		}
		if !errors.Is(err, websession.ErrNoSession) {
			return nil, errors.Join(errSessionStore, err)
		}
	}
	if err := g.auth.checkBearer(r); err != nil {
		return nil, err
	}
	return cliCaller{}, nil
}

// The session store failed. Unlike a missing credential, it answers 500.
var errSessionStore = errors.New("the session store failed")

// Wraps next so that it serves only requests that carry a caller, which
// callerOf then returns.
func (g gate) middleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c, err := g.caller(r)
		if err != nil {
			writeAuthError(w, err)
			return
		}
		next.ServeHTTP(w, withCaller(r, c))
	})
}

// Wraps next so that it serves only requests that carry the master token.
func (g gate) masterOnly(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if err := g.auth.checkBearer(r); err != nil {
			writeAuthError(w, err)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func writeAuthError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, errSessionStore):
		writeStoreError(w, err, "Authenticate a request")
	case errors.Is(err, config.ErrNoAuthorization):
		writeError(w, "unauthorized", http.StatusUnauthorized)
	default:
		writeError(w, err.Error(), http.StatusUnauthorized)
	}
}

// Logs a session store failure under the given action and log attributes, and
// answers 500 with a fixed body that leaves the failure out.
func writeStoreError(w http.ResponseWriter, err error, action string, attrs ...slog.Attr) {
	slog.LogAttrs(context.Background(), slog.LevelError, action, append(attrs, slog.Any("error", err))...)
	writeError(w, errSessionStore.Error(), http.StatusInternalServerError)
}

// Starts and revokes browser sessions, and closes the WebSockets of each
// session that ends (ADR 0025).
type browserSessions struct {
	store *websession.Store
	ws    *WSHandler
}

// Starts a session of the given name, as websession.Store.Start does, and
// closes the WebSockets of the session it replaces.
func (b browserSessions) start(ctx context.Context, name approval.SessionName) (websession.Cookie, error) {
	cookie, err := b.store.Start(ctx, name)
	if err == nil {
		b.ws.closeSession(name)
	}
	return cookie, err
}

// Ends the live session of the given name and closes its WebSockets. Errors
// with websession.ErrNoSession when no session of that name is live.
func (b browserSessions) revoke(ctx context.Context, name approval.SessionName) error {
	err := b.store.Revoke(ctx, name)
	if err == nil {
		b.ws.closeSession(name)
	}
	return err
}

// Logs browsers in, and lists and revokes their sessions (ADR 0025).
type sessionHandlers struct {
	gate
	ws *WSHandler
}

// Returns the browser sessions in the gate's store.
func (h sessionHandlers) browsers() browserSessions { return browserSessions{h.sessions, h.ws} }

// Listing and revoking sessions take only the master token, so a session cannot
// make sessions (ADR 0025).
func (h sessionHandlers) registerMaster(mux *http.ServeMux) {
	mux.Handle("GET "+apiclient.PathSessions, h.masterOnly(http.HandlerFunc(h.HandleList)))
	mux.Handle("DELETE "+apiclient.SessionPattern, h.masterOnly(http.HandlerFunc(h.HandleRevoke)))
}

// Registers the routes that change the calling browser session's push
// subscription.
func (h sessionHandlers) registerBrowser(mux *http.ServeMux) {
	mux.HandleFunc("PUT "+apiclient.PathPush, h.HandlePushSubscribe)
	mux.HandleFunc("DELETE "+apiclient.PathPush, h.HandlePushUnsubscribe)
}

func (h sessionHandlers) registerLogin(mux *http.ServeMux) {
	mux.HandleFunc("POST "+apiclient.PathAuth, h.HandleLogin)
}

// Exchanges a login token for a session of the name that it carries, and sets
// the session's cookie. A live session of that name ends and its WebSockets
// close.
func (h sessionHandlers) HandleLogin(w http.ResponseWriter, r *http.Request) {
	var req AuthRequest
	if !decodeBody(w, r, &req) {
		return
	}
	if req.Token == "" {
		writeError(w, "missing token", http.StatusBadRequest)
		return
	}
	name, err := h.auth.redeemLoginToken(req.Token)
	if err != nil {
		writeError(w, "invalid or expired token", http.StatusUnauthorized)
		return
	}
	cookie, err := h.browsers().start(r.Context(), name)
	if err != nil {
		writeStoreError(w, err, "Start a browser session", name.LogAttr())
		return
	}
	setSessionCookie(w, r, cookie)
	writeJSON(w, ActionResponse{Status: ActionAuthenticated})
}

func (h sessionHandlers) HandleList(w http.ResponseWriter, r *http.Request) {
	list, err := h.sessions.List(r.Context())
	if err != nil {
		writeStoreError(w, err, "List the browser sessions")
		return
	}
	writeJSON(w, SessionList{Sessions: list})
}

// Ends the session that r's path names, and closes its WebSockets.
func (h sessionHandlers) HandleRevoke(w http.ResponseWriter, r *http.Request) {
	name := sessionName(r)
	switch err := h.browsers().revoke(r.Context(), name); {
	case errors.Is(err, websession.ErrNoSession):
		writeError(w, err.Error(), http.StatusNotFound)
		return
	case err != nil:
		writeStoreError(w, err, "Revoke a browser session", name.LogAttr())
		return
	}
	writeJSON(w, ActionResponse{Status: ActionRevoked})
}

// Sets the push subscription of the calling browser session.
func (h sessionHandlers) HandlePushSubscribe(w http.ResponseWriter, r *http.Request) {
	var sub push.Subscription
	if !decodeBody(w, r, &sub) {
		return
	}
	writePushResult(w, r, callerOf(r).setPushSubscription(r.Context(), sub), ActionSubscribed)
}

// Deletes the push subscription of the calling browser session.
func (h sessionHandlers) HandlePushUnsubscribe(w http.ResponseWriter, r *http.Request) {
	writePushResult(w, r, callerOf(r).deletePushSubscription(r.Context()), ActionUnsubscribed)
}

// Answers a change to the push subscription of r's caller with an
// ActionResponse of the given status. Answers 403 to the CLI, and 401 when the
// session has ended, as the gate does.
func writePushResult(w http.ResponseWriter, r *http.Request, err error, done ActionStatus) {
	switch {
	case errors.Is(err, errNotABrowser):
		writeError(w, err.Error(), http.StatusForbidden)
	case errors.Is(err, websession.ErrNoSession):
		writeError(w, err.Error(), http.StatusUnauthorized)
	case err != nil:
		writeStoreError(w, err, "Change a push subscription", callerOf(r).logAttrs()...)
	default:
		writeJSON(w, ActionResponse{Status: done})
	}
}
