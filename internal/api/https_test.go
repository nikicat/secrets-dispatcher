package api

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/nikicat/secrets-dispatcher/internal/apiclient"
	"github.com/nikicat/secrets-dispatcher/internal/approval"
	"github.com/nikicat/secrets-dispatcher/internal/testutil"
)

// Starts a server with an HTTPS listener for "localhost", and returns it with
// a client that trusts its certificate and the root URL that it reports.
func startHTTPS(t *testing.T, g gate) (*Server, *http.Client, apiclient.BaseURL) {
	t.Helper()
	certFile, keyFile := testutil.WriteCert(t, t.TempDir(), "localhost")
	cert, err := tls.LoadX509KeyPair(certFile, keyFile)
	require.NoError(t, err)
	server, err := NewServer(ServerConfig{
		Addr:     "127.0.0.1:0",
		Manager:  approval.NewManagerForTest(approval.ManagerConfig{}),
		Auth:     g.auth,
		Sessions: g.sessions,
		HTTPS:    &HTTPSListener{Addr: "127.0.0.1:0", Cert: cert},
	}, oneClient(testClient, testSocket))
	require.NoError(t, err)
	require.NoError(t, server.Start())
	t.Cleanup(func() { server.Shutdown(context.Background()) })

	pem, err := os.ReadFile(certFile)
	require.NoError(t, err)
	roots := x509.NewCertPool()
	require.True(t, roots.AppendCertsFromPEM(pem))
	client := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{
		TLSClientConfig: &tls.Config{RootCAs: roots, ServerName: "localhost"},
	}}
	url, ok := server.HTTPSURL()
	require.True(t, ok)
	return server, client, url
}

// Sends a request to the given URL with the given credential, and returns its status.
func statusOf(t *testing.T, client *http.Client, method, url string, authorize func(*http.Request)) int {
	t.Helper()
	req, err := http.NewRequestWithContext(t.Context(), method, url, nil)
	require.NoError(t, err)
	authorize(req)
	resp, err := client.Do(req)
	require.NoError(t, err)
	resp.Body.Close()
	return resp.StatusCode
}

// A browser on another host logs in over HTTPS and gets a Secure cookie that
// opens the API (ADR 0025).
func TestHTTPSLoginSetsASecureCookie(t *testing.T) {
	g := newTestGate(t)
	_, client, base := startHTTPS(t, g)

	token, err := g.auth.GenerateJWT("phone")
	require.NoError(t, err)
	resp, err := client.Post(base.URL(apiclient.PathAuth), "application/json", strings.NewReader(`{"token":"`+token+`"}`))
	require.NoError(t, err)
	resp.Body.Close()
	require.Equal(t, http.StatusOK, resp.StatusCode)
	cookies := resp.Cookies()
	require.Len(t, cookies, 1)
	assert.True(t, cookies[0].Secure)

	byCookie := func(r *http.Request) { r.AddCookie(cookies[0]) }
	assert.Equal(t, http.StatusOK, statusOf(t, client, http.MethodGet, base.URL(apiclient.PathStatus), byCookie))
}

// The HTTPS listener serves only the routes that browsers use, so neither a
// signing request nor the master token's session routes reach it (ADR 0025).
func TestHTTPSListenerServesOnlyBrowserRoutes(t *testing.T) {
	g := newTestGate(t)
	_, client, base := startHTTPS(t, g)
	byToken := func(r *http.Request) { g.auth.Token().Authorize(r.Header) }

	status, err := apiclient.GetJSON[StatusResponse](t.Context(), apiclient.New(base, g.auth.Token(), client), apiclient.PathStatus)
	require.NoError(t, err)
	assert.Regexp(t, `^https://localhost:\d+$`, status.HTTPSURL)
	for _, route := range []struct{ method, path string }{
		{http.MethodPost, apiclient.PathGPGSign},
		{http.MethodGet, apiclient.PathSessions},
		{http.MethodDelete, apiclient.SessionPath("phone")},
	} {
		assert.Equal(t, http.StatusNotFound, statusOf(t, client, route.method, base.URL(route.path), byToken), route.path)
	}
}

// The local listener's cookie is not Secure, since it is plain HTTP.
func TestLocalLoginCookieIsNotSecure(t *testing.T) {
	h := newTestSessionHandlers(t)
	token, err := h.auth.GenerateJWT("laptop")
	require.NoError(t, err)
	cookies := postLogin(t, h, token).Result().Cookies()
	require.Len(t, cookies, 1)
	assert.False(t, cookies[0].Secure)
}

// A certificate that names no DNS host gives a browser no name to verify, so
// the server refuses it.
func TestHTTPSListenerNeedsACertificateWithADNSName(t *testing.T) {
	certFile, keyFile := testutil.WriteCert(t, t.TempDir())
	cert, err := tls.LoadX509KeyPair(certFile, keyFile)
	require.NoError(t, err)
	g := newTestGate(t)
	_, err = NewServer(ServerConfig{
		Addr:     "127.0.0.1:0",
		Manager:  approval.NewManagerForTest(approval.ManagerConfig{}),
		Auth:     g.auth,
		Sessions: g.sessions,
		HTTPS:    &HTTPSListener{Addr: "127.0.0.1:0", Cert: cert},
	}, oneClient(testClient, testSocket))
	assert.ErrorContains(t, err, "names no DNS host")
}
