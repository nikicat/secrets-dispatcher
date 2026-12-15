package api

import (
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/coder/websocket"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/nikicat/secrets-dispatcher/internal/apiclient"
	"github.com/nikicat/secrets-dispatcher/internal/approval"
	"github.com/nikicat/secrets-dispatcher/internal/proxy"
)

// Serves a request through the server's router with the given credential.
func serveRouted(h sessionHandlers, method, path string, body io.Reader, authorize func(*http.Request)) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, path, body)
	authorize(req)
	rr := httptest.NewRecorder()
	routes{&Handlers{}, h}.local().ServeHTTP(rr, req)
	return rr
}

// Authorizes a request by a browser session's cookie, as mintSession gives it.
func byCookie(cookie string) func(*http.Request) {
	return func(r *http.Request) { r.Header.Set("Cookie", cookie) }
}

// Authorizes a request by the master token.
func byToken(a *Auth) func(*http.Request) {
	return func(r *http.Request) { a.Token().Authorize(r.Header) }
}

// Only the master token lists or revokes sessions, so a browser session cannot
// end another one (ADR 0025).
func TestSessionRoutesTakeOnlyTheMasterToken(t *testing.T) {
	h := newTestSessionHandlers(t)
	cookie := mintSession(t, h.gate, "phone")

	requireStatus(t, serveRouted(h, http.MethodGet, apiclient.PathSessions, nil, byCookie(cookie)), http.StatusUnauthorized)
	requireStatus(t, serveRouted(h, http.MethodDelete, apiclient.SessionPath("phone"), nil, byCookie(cookie)), http.StatusUnauthorized)

	list := decodeResponse[SessionList](t, serveRouted(h, http.MethodGet, apiclient.PathSessions, nil, byToken(h.auth)), http.StatusOK)
	require.Len(t, list.Sessions, 1)
	assert.Equal(t, approval.SessionName("phone"), list.Sessions[0].Name)

	requireStatus(t, serveRouted(h, http.MethodDelete, apiclient.SessionPath("phone"), nil, byToken(h.auth)), http.StatusOK)
	requireStatus(t, serveRouted(h, http.MethodDelete, apiclient.SessionPath("phone"), nil, byToken(h.auth)), http.StatusNotFound)
	requireStatus(t, serveRouted(h, http.MethodGet, apiclient.PathStatus, nil, byCookie(cookie)), http.StatusUnauthorized)
}

// A session's name reaches the revoke handler unchanged.
func TestSessionPathRoundTripsThroughSessionPattern(t *testing.T) {
	name := approval.SessionName("phone-2")
	var got approval.SessionName
	mux := http.NewServeMux()
	mux.HandleFunc("DELETE "+apiclient.SessionPattern, func(_ http.ResponseWriter, r *http.Request) { got = sessionName(r) })

	mux.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodDelete, apiclient.SessionPath(name), nil))

	assert.Equal(t, name, got)
}

// Ending a session, by revoking it or by a new login under its name, closes
// its WebSockets at once and leaves the others open (ADR 0025).
func TestEndingASessionClosesItsWebSockets(t *testing.T) {
	for _, tc := range []struct {
		name string
		end  func(browserSessions, approval.SessionName) error
	}{
		{"revoke", func(b browserSessions, name approval.SessionName) error { return b.revoke(t.Context(), name) }},
		{"login", func(b browserSessions, name approval.SessionName) error {
			_, err := b.start(t.Context(), name)
			return err
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newWSFixture(t)
			phone, other := f.dialAs("phone"), f.dialAs("other")
			f.read(phone, wsSnapshot)
			f.read(other, wsSnapshot)

			require.NoError(t, tc.end(browserSessions{f.gate.sessions, f.handler}, "phone"))

			_, _, err := phone.Read(f.ctx)
			assert.Equal(t, websocket.StatusNormalClosure, websocket.CloseStatus(err))
			f.handler.OnClientConnected(proxy.ClientInfo{Name: testClient})
			f.read(other, wsClientConnected)
		})
	}
}

// A session that expires closes its WebSockets at the next ping (ADR 0025).
func TestExpiredSessionClosesItsWebSockets(t *testing.T) {
	handler := NewWSHandler(approval.NewManagerForTest(approval.ManagerConfig{}), oneClient(testClient, testSocket), 0)
	handler.pingPeriod = 10 * time.Millisecond
	f := serveWS(t, gate{newTestAuth(t), newTestSessionsIdle(t, time.Second)}, handler)
	phone := f.dialAs("phone")
	f.read(phone, wsSnapshot)

	_, _, err := phone.Read(f.ctx)
	assert.Equal(t, websocket.StatusNormalClosure, websocket.CloseStatus(err))
}

// A session store failure answers 500 with a fixed body at every route that
// reads the store.
func TestSessionStoreFailureAnswersAFixedBody(t *testing.T) {
	h := newTestSessionHandlers(t)
	cookie := mintSession(t, h.gate, "phone")
	token, err := h.auth.GenerateJWT("laptop")
	require.NoError(t, err)
	require.NoError(t, h.sessions.Close())

	for name, rr := range map[string]*httptest.ResponseRecorder{
		"gate":   serveRouted(h, http.MethodGet, apiclient.PathStatus, nil, byCookie(cookie)),
		"login":  postLogin(t, h, token),
		"list":   serveRouted(h, http.MethodGet, apiclient.PathSessions, nil, byToken(h.auth)),
		"revoke": serveRouted(h, http.MethodDelete, apiclient.SessionPath("phone"), nil, byToken(h.auth)),
	} {
		t.Run(name, func(t *testing.T) {
			assertErrorBody(t, rr, http.StatusInternalServerError, errSessionStore.Error())
		})
	}
}
