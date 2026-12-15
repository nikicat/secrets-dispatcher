package api

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/coder/websocket"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/nikicat/secrets-dispatcher/internal/apiclient"
	"github.com/nikicat/secrets-dispatcher/internal/approval"
	"github.com/nikicat/secrets-dispatcher/internal/proxy"
)

// Serves a request through the server's router with the given credential.
func serveRouted(h sessionHandlers, method, path string, authorize func(*http.Request)) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, path, nil)
	authorize(req)
	rr := httptest.NewRecorder()
	newRouter(&Handlers{}, h.ws, h.gate).ServeHTTP(rr, req)
	return rr
}

// Only the master token lists or revokes sessions, so a browser session cannot
// end another one (ADR 0025).
func TestSessionRoutesTakeOnlyTheMasterToken(t *testing.T) {
	h := newTestSessionHandlers(t)
	cookie := mintSession(t, h.gate, "phone")
	byCookie := func(r *http.Request) { r.Header.Set("Cookie", cookie) }
	byToken := func(r *http.Request) { h.auth.Token().Authorize(r.Header) }

	requireStatus(t, serveRouted(h, http.MethodGet, apiclient.PathSessions, byCookie), http.StatusUnauthorized)
	requireStatus(t, serveRouted(h, http.MethodDelete, apiclient.SessionPath("phone"), byCookie), http.StatusUnauthorized)

	list := decodeResponse[SessionList](t, serveRouted(h, http.MethodGet, apiclient.PathSessions, byToken), http.StatusOK)
	require.Len(t, list.Sessions, 1)
	assert.Equal(t, approval.SessionName("phone"), list.Sessions[0].Name)

	requireStatus(t, serveRouted(h, http.MethodDelete, apiclient.SessionPath("phone"), byToken), http.StatusOK)
	requireStatus(t, serveRouted(h, http.MethodDelete, apiclient.SessionPath("phone"), byToken), http.StatusNotFound)
	requireStatus(t, serveRouted(h, http.MethodGet, apiclient.PathStatus, byCookie), http.StatusUnauthorized)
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

// Ending a session closes its WebSockets at once, and leaves the others open.
func TestEndingASessionClosesItsWebSockets(t *testing.T) {
	f := newWSFixture(t)
	phone, other := f.dialAs("phone"), f.dialAs("other")
	f.read(phone, wsSnapshot)
	f.read(other, wsSnapshot)

	f.handler.closeSession("phone")

	_, _, err := phone.Read(f.ctx)
	assert.Equal(t, websocket.StatusNormalClosure, websocket.CloseStatus(err))
	f.handler.OnClientConnected(proxy.ClientInfo{Name: testClient})
	f.read(other, wsClientConnected)
}
