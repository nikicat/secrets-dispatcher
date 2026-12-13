package httpproxy

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/nikicat/secrets-dispatcher/internal/approval"
)

// A remote's proxy answers 503 while the backend cannot load its credentials,
// and serves once the backend can.
func TestRemoteHandlerLoadsOnceBackendIsReady(t *testing.T) {
	backend := &fakeBackend{items: map[string][]byte{}, locked: true}
	handlers := RemoteHandlers(Config{Backend: backend, APIs: []APIConfig{githubAPI()}}, []approval.RemoteName{remoteName})
	p := httptest.NewServer(handlers[remoteName])
	t.Cleanup(p.Close)

	status, body := send(t, p.Client(), newRequest(t, "GET", p.URL+caPath("github")))
	require.Equal(t, http.StatusServiceUnavailable, status)
	assert.Contains(t, body, "locked")

	backend.locked = false
	status, _ = send(t, p.Client(), newRequest(t, "GET", p.URL+caPath("github")))
	assert.Equal(t, http.StatusOK, status)
	assert.Len(t, backend.items, 2, "the CA and the remote's client secret")
}
