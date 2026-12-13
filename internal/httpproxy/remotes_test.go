package httpproxy

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// A remote's proxy answers 503 while the backend is locked, and serves once it
// is unlocked.
func TestRemoteHandlerLoadsOnceBackendIsReady(t *testing.T) {
	backend := &fakeBackend{items: map[string][]byte{}, locked: true}
	p := httptest.NewServer(NewLazy(Config{Backend: backend, APIs: []APIConfig{githubAPI()}}).Handler(RemoteChannel(remoteName)))
	t.Cleanup(p.Close)
	getCA := func() (int, string) {
		return send(t, p.Client(), newRequest(t, http.MethodGet, p.URL+caPath(githubAPI().Name)))
	}

	status, body := getCA()
	require.Equal(t, http.StatusServiceUnavailable, status)
	assert.Equal(t, unloaded.text()+"\n", body, "the backend's error stays in the log")

	backend.locked = false
	status, _ = getCA()
	assert.Equal(t, http.StatusOK, status)
	assert.Len(t, backend.items, 2, "the CA and the remote's client secret")
}
