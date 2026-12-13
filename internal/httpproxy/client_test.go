package httpproxy

import (
	"encoding/pem"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/nikicat/secrets-dispatcher/internal/approval"
)

// A local profile's launcher fetches every API's CA at once.
func TestProxyServesTheCABundle(t *testing.T) {
	px, err := New(t.Context(), Config{Backend: &fakeBackend{items: map[string][]byte{}}, APIs: []APIConfig{githubAPI(), slackAPI()}})
	require.NoError(t, err)
	h, err := px.Handler(t.Context(), approval.ProfileName("work").Client())
	require.NoError(t, err)
	p := httptest.NewServer(h)
	t.Cleanup(p.Close)

	rest, err := FetchCAs(t.Context(), p.URL)
	require.NoError(t, err)
	for _, a := range px.apis {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		require.NotNil(t, block)
		assert.Equal(t, a.CA.Leaf.Raw, block.Bytes)
	}
	assert.Empty(t, rest)
}

// A launcher that asks before the credentials load gets the proxy's refusal.
func TestFetchCAsErrorsUntilTheProxyLoads(t *testing.T) {
	backend := &fakeBackend{items: map[string][]byte{}, locked: true}
	p := httptest.NewServer(NewLazy(Config{Backend: backend, APIs: []APIConfig{githubAPI()}}).Handler(approval.ProfileName("work").Client()))
	t.Cleanup(p.Close)

	_, err := FetchCAs(t.Context(), p.URL)
	assert.ErrorContains(t, err, unloaded.reason)
}
