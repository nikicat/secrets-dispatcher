package api

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"time"

	"github.com/nikicat/secrets-dispatcher/internal/apiclient"
	"github.com/nikicat/secrets-dispatcher/internal/approval"
	"github.com/nikicat/secrets-dispatcher/internal/config"
	"github.com/nikicat/secrets-dispatcher/internal/websession"
)

// Tells who sent an API request: a browser by its session's cookie, or the CLI
// by the master token (ADR 0006, ADR 0025).
type gate struct {
	auth     *Auth
	sessions *websession.Store
}

type userKey struct{}

// Returns the user of a request that the gate let through.
func userOf(r *http.Request) approval.User { return r.Context().Value(userKey{}).(approval.User) }

// Returns the user that r carries: the session that its cookie names, or the
// CLI when it carries the master token. Errors as checkBearer does when it
// carries neither.
func (g gate) user(r *http.Request) (approval.User, error) {
	if cookie, err := r.Cookie(sessionCookieName); err == nil {
		name, err := g.sessions.Lookup(r.Context(), websession.Cookie(cookie.Value))
		if err == nil {
			return name, nil
		}
		if !errors.Is(err, websession.ErrNoSession) {
			return nil, errors.Join(errSessionStore, err)
		}
	}
	if err := g.auth.checkBearer(r); err != nil {
		return nil, err
	}
	return approval.SurfaceCLI, nil
}

// The session store failed, so the request's user is unknown.
var errSessionStore = errors.New("read the browser sessions")

// Wraps next so that it serves only requests that carry a user, which userOf
// then returns.
func (g gate) middleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		user, err := g.user(r)
		if err != nil {
			writeAuthError(w, err)
			return
		}
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), userKey{}, user)))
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
		slog.Error("Authenticate a request", "error", err)
		writeError(w, errSessionStore.Error(), http.StatusInternalServerError)
	case errors.Is(err, config.ErrNoAuthorization):
		writeError(w, "unauthorized", http.StatusUnauthorized)
	default:
		writeError(w, err.Error(), http.StatusUnauthorized)
	}
}

// Logs browsers in, and lists and revokes their sessions (ADR 0025).
type sessionHandlers struct {
	gate
	ws *WSHandler
}

// Registers login and the session routes on the given mux. Listing and revoking
// sessions take only the master token, so a session cannot make sessions (ADR 0025).
func (h sessionHandlers) register(mux *http.ServeMux) {
	mux.HandleFunc("POST "+apiclient.PathAuth, h.HandleLogin)
	mux.Handle("GET "+apiclient.PathSessions, h.masterOnly(http.HandlerFunc(h.HandleList)))
	mux.Handle("DELETE "+apiclient.SessionPattern, h.masterOnly(http.HandlerFunc(h.HandleRevoke)))
}

// Exchanges a login token for a session of the name that it carries, and sets
// the session's cookie. A session of that name that was live ends.
func (h sessionHandlers) HandleLogin(w http.ResponseWriter, r *http.Request) {
	var req AuthRequest
	if !decodeBody(w, r, &req) {
		return
	}
	if req.Token == "" {
		writeError(w, "missing token", http.StatusBadRequest)
		return
	}
	claims, err := h.auth.ValidateJWT(req.Token)
	if err != nil || !h.auth.consumeJTI(jti(claims.Jti), time.Unix(claims.Exp, 0)) {
		writeError(w, "invalid or expired token", http.StatusUnauthorized)
		return
	}
	cookie, err := h.sessions.Start(r.Context(), claims.Name)
	if err != nil {
		slog.Error("Start a browser session", "session", claims.Name, "error", err)
		writeError(w, "failed to create session", http.StatusInternalServerError)
		return
	}
	h.ws.closeSession(claims.Name)
	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookieName,
		Value:    string(cookie),
		Path:     "/",
		HttpOnly: true,
		SameSite: http.SameSiteStrictMode,
	})
	writeJSON(w, ActionResponse{Status: ActionAuthenticated})
}

func (h sessionHandlers) HandleList(w http.ResponseWriter, r *http.Request) {
	list, err := h.sessions.List(r.Context())
	if err != nil {
		writeError(w, err.Error(), http.StatusInternalServerError)
		return
	}
	writeJSON(w, SessionList{Sessions: list})
}

// Ends the session that r's path names, and closes its WebSockets.
func (h sessionHandlers) HandleRevoke(w http.ResponseWriter, r *http.Request) {
	name := sessionName(r)
	switch err := h.sessions.Revoke(r.Context(), name); {
	case errors.Is(err, websession.ErrNoSession):
		writeError(w, err.Error(), http.StatusNotFound)
		return
	case err != nil:
		writeError(w, err.Error(), http.StatusInternalServerError)
		return
	}
	h.ws.closeSession(name)
	writeJSON(w, ActionResponse{Status: ActionRevoked})
}
