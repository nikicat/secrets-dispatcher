package api

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/nikicat/secrets-dispatcher/internal/apiclient"
	"github.com/nikicat/secrets-dispatcher/internal/approval"
	"github.com/nikicat/secrets-dispatcher/internal/config"
	"github.com/nikicat/secrets-dispatcher/internal/websession"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Builds an Auth on a fresh state directory and fails the test on error.
func newTestAuth(t *testing.T) *Auth {
	t.Helper()
	auth, err := NewAuth(config.StateDir(t.TempDir()))
	require.NoError(t, err)
	return auth
}

// Opens a session store in a fresh directory, closed when the test ends.
func newTestSessions(t *testing.T) *websession.Store {
	t.Helper()
	return newTestSessionsIdle(t, time.Hour)
}

// Opens a session store whose sessions expire after the given idle time, closed
// when the test ends.
func newTestSessionsIdle(t *testing.T, idle time.Duration) *websession.Store {
	t.Helper()
	s, err := websession.Open(t.Context(), config.StateDir(t.TempDir()).Sessions(), idle)
	require.NoError(t, err)
	t.Cleanup(func() { assert.NoError(t, s.Close()) })
	return s
}

func newTestGate(t *testing.T) gate { return gate{newTestAuth(t), newTestSessions(t)} }

// Fails the test as requireStatus does, and checks the message in the JSON error
// body.
func assertErrorBody(t *testing.T, rr *httptest.ResponseRecorder, wantStatus int, want string) {
	t.Helper()
	assert.Equal(t, want, decodeResponse[apiclient.ErrorResponse](t, rr, wantStatus).Error)
}

// Serves a GET through the gate's middleware with the given Authorization
// header and reports whether the wrapped handler ran.
func serveThroughMiddleware(g gate, header string) (called bool, rr *httptest.ResponseRecorder) {
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		called = true
		w.WriteHeader(http.StatusOK)
	})
	req := httptest.NewRequest(http.MethodGet, "/test", nil)
	if header != "" {
		req.Header.Set("Authorization", header)
	}
	rr = httptest.NewRecorder()
	g.middleware(handler).ServeHTTP(rr, req)
	return called, rr
}

func TestAuth_Middleware_ValidToken(t *testing.T) {
	g := newTestGate(t)

	header := http.Header{}
	g.auth.Token().Authorize(header)
	called, rr := serveThroughMiddleware(g, header.Get("Authorization"))

	assert.True(t, called, "handler was not called")
	assert.Equal(t, http.StatusOK, rr.Code)
}

func TestAuth_Middleware_Rejects(t *testing.T) {
	g := newTestGate(t)
	auth := g.auth

	tests := []struct {
		name    string
		header  string
		wantErr string
	}{
		{"no header", "", "unauthorized"},
		{"wrong token", "Bearer wrong-token", "invalid token"},
		{"no scheme", string(auth.Token()), "invalid Authorization header format"},
		{"wrong scheme", "Basic " + string(auth.Token()), "invalid Authorization header format"},
		{"empty bearer", "Bearer ", "invalid token"},
		{"no space", "Bearer" + string(auth.Token()), "invalid Authorization header format"},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			called, rr := serveThroughMiddleware(g, tc.header)

			assert.False(t, called, "handler should not be called")
			assertErrorBody(t, rr, http.StatusUnauthorized, tc.wantErr)
		})
	}
}

// Returns the session handlers of a fresh gate, over a WebSocket handler of a
// default manager.
func newTestSessionHandlers(t *testing.T) sessionHandlers {
	t.Helper()
	ws := NewWSHandler(approval.NewManagerForTest(approval.ManagerConfig{}), oneClient(testClient, testSocket), 0)
	return sessionHandlers{newTestGate(t), ws}
}

// Posts the given login token to the handler's login endpoint and returns the
// response.
func postLogin(t *testing.T, h sessionHandlers, token string) *httptest.ResponseRecorder {
	t.Helper()
	body, err := json.Marshal(AuthRequest{Token: token})
	require.NoError(t, err)
	rr := httptest.NewRecorder()
	h.HandleLogin(rr, httptest.NewRequest(http.MethodPost, apiclient.PathAuth, bytes.NewReader(body)))
	return rr
}

// Exchanges a fresh login token for the named session through the handler,
// and returns the session's cookie.
func login(t *testing.T, h sessionHandlers, name approval.SessionName) *http.Cookie {
	t.Helper()
	token, err := h.auth.GenerateJWT(name)
	require.NoError(t, err)
	rr := postLogin(t, h, token)
	requireStatus(t, rr, http.StatusOK)
	cookies := rr.Result().Cookies()
	require.Len(t, cookies, 1)
	return cookies[0]
}

// A session's cookie is random, never the master token (ADR 0006), and names
// the session it started.
func TestLoginCookieNamesItsSession(t *testing.T) {
	h := newTestSessionHandlers(t)
	phone, laptop := login(t, h, "phone"), login(t, h, "laptop")

	assert.NotEqual(t, string(h.auth.Token()), phone.Value)
	assert.NotEqual(t, phone.Value, laptop.Value)
	assert.Equal(t, sessionCookieName, phone.Name)
	assert.True(t, phone.HttpOnly)
	assert.Equal(t, http.SameSiteStrictMode, phone.SameSite)

	user, err := userByCookie(h, phone.Value)
	require.NoError(t, err)
	assert.Equal(t, approval.SessionName("phone"), user)

	_, err = userByCookie(h, string(h.auth.Token()))
	assert.ErrorIs(t, err, config.ErrNoAuthorization, "the master token is no session cookie")
}

// Returns the user that the handlers resolve for a request carrying the given
// session cookie value.
func userByCookie(h sessionHandlers, value string) (approval.User, error) {
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.AddCookie(&http.Cookie{Name: sessionCookieName, Value: value})
	c, err := h.caller(req)
	if err != nil {
		return nil, err
	}
	return c.user(), nil
}

// TestLoginJWTIsSingleUse verifies that a login JWT can be redeemed for a session
// exactly once: a replay of the same token (e.g. captured from launcher/browser
// argv) is rejected even while still within its validity window.
func TestLoginJWTIsSingleUse(t *testing.T) {
	auth := newTestAuth(t)

	token, err := auth.GenerateJWT("test")
	require.NoError(t, err)

	// First redemption succeeds.
	name, err := auth.redeemLoginToken(token)
	require.NoError(t, err)
	assert.Equal(t, approval.SessionName("test"), name)
	// Replay of the same token is rejected.
	_, err = auth.redeemLoginToken(token)
	assert.Error(t, err)

	// The signature/expiry are still valid — only single-use blocks the replay.
	_, err = auth.ValidateJWT(token)
	assert.NoError(t, err, "token remains cryptographically valid; single-use is enforced separately")
}

// TestValidateJWTRejectsMissingJti: a correctly signed token whose claims lack
// a jti (the pre-single-use format) must be rejected outright. If it were
// accepted, "" would act as the shared nonce for every such token and replay
// protection would silently key on nothing.
func TestValidateJWTRejectsMissingJti(t *testing.T) {
	auth := newTestAuth(t)

	claims := liveClaims()
	claims.Jti = ""
	token := signJWT(t, auth, claims)

	_, err := auth.ValidateJWT(token)
	assert.ErrorContains(t, err, "jti", "token without jti must be rejected as malformed")
}

// A login token's name claim names the session it starts, so a token without
// one is malformed.
func TestValidateJWTRejectsMissingName(t *testing.T) {
	auth := newTestAuth(t)

	claims := liveClaims()
	claims.Name = ""
	token := signJWT(t, auth, claims)

	_, err := auth.ValidateJWT(token)
	assert.ErrorContains(t, err, "name")
}

// A login token whose name claim is not a session name is malformed.
func TestValidateJWTRejectsMalformedName(t *testing.T) {
	auth := newTestAuth(t)

	claims := liveClaims()
	claims.Name = "a/b"
	token := signJWT(t, auth, claims)

	_, err := auth.ValidateJWT(token)
	assert.ErrorContains(t, err, "session name")
}

// The same login token cannot be exchanged for a session cookie twice.
func TestHandleLoginRejectsReplayedToken(t *testing.T) {
	h := newTestSessionHandlers(t)

	token, err := h.auth.GenerateJWT("phone")
	require.NoError(t, err)

	requireStatus(t, postLogin(t, h, token), http.StatusOK)
	assert.Equal(t, http.StatusUnauthorized, postLogin(t, h, token).Code, "replayed token must be rejected")
}

// A request resolved through the API names what authenticated it: the session
// that its cookie names, or the CLI for the master token (ADR 0025).
func TestAuth_UserDecides(t *testing.T) {
	for _, tc := range []struct {
		name      string
		authorize func(*http.Request, gate)
		want      approval.User
	}{
		{"cookie", func(r *http.Request, g gate) { r.Header.Set("Cookie", mintSession(t, g, "phone")) }, approval.SessionName("phone")},
		{"bearer", func(r *http.Request, g gate) { g.auth.Token().Authorize(r.Header) }, approval.SurfaceCLI},
	} {
		t.Run(tc.name, func(t *testing.T) {
			mgr := approval.NewManagerForTest(approval.ManagerConfig{})
			handlers := testHandlers(t, mgr)
			g := newTestGate(t)
			pending := startPending(t, mgr, approval.SecretObject{Path: "/test/item"})
			mux := http.NewServeMux()
			handlers.registerBrowser(mux)
			req := httptest.NewRequest(http.MethodPost, "/api/v1/pending/"+string(pending.ID)+"/deny", nil)
			tc.authorize(req, g)

			rr := httptest.NewRecorder()
			g.middleware(mux).ServeHTTP(rr, req)

			requireStatus(t, rr, http.StatusOK)
			pending.wait(t)
			entry, ok := mgr.GetHistoryEntry(pending.ID)
			require.True(t, ok)
			assert.Equal(t, approval.Denial(tc.want), entry.Decision)
		})
	}
}
