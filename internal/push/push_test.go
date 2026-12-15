package push

import (
	"crypto/ecdh"
	"crypto/rand"
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestVAPIDPublicKeyIsAnUncompressedPoint(t *testing.T) {
	key, err := NewVAPIDKey()
	require.NoError(t, err)
	raw, err := b64.DecodeString(string(key.PublicKey()))
	require.NoError(t, err)
	assert.Len(t, raw, 65)
	assert.Equal(t, byte(4), raw[0])
}

func TestVAPIDKeyReadsItsText(t *testing.T) {
	key, err := NewVAPIDKey()
	require.NoError(t, err)
	text, err := key.MarshalText()
	require.NoError(t, err)
	var read VAPIDKey
	require.NoError(t, read.UnmarshalText(text))
	assert.Equal(t, key.PublicKey(), read.PublicKey())
}

func TestVAPIDKeyRejectsMalformedText(t *testing.T) {
	for name, text := range map[string]string{
		"not base64":  "not base64!",
		"zero scalar": b64.EncodeToString(make([]byte, 32)),
	} {
		t.Run(name, func(t *testing.T) {
			var key VAPIDKey
			assert.Error(t, key.UnmarshalText([]byte(text)))
		})
	}
}

// Returns a fresh browser key, as a browser's subscription spells it.
func newBrowserKey(t *testing.T) string {
	t.Helper()
	key, err := ecdh.P256().GenerateKey(rand.Reader)
	require.NoError(t, err)
	return b64.EncodeToString(key.PublicKey().Bytes())
}

// Returns a subscription's JSON with the given fields.
func subscriptionJSON(t *testing.T, endpoint, p256dh string, auth []byte) string {
	t.Helper()
	out, err := json.Marshal(map[string]any{"endpoint": endpoint, "keys": map[string]string{
		"p256dh": p256dh, "auth": b64.EncodeToString(auth)}})
	require.NoError(t, err)
	return string(out)
}

// Returns a subscription's JSON with a fresh browser key, as a browser sends it.
func browserJSON(t *testing.T, endpoint string) string {
	t.Helper()
	return subscriptionJSON(t, endpoint, newBrowserKey(t), make([]byte, authSecretLen))
}

func TestSubscriptionParsesABrowsersJSON(t *testing.T) {
	for _, endpoint := range []Endpoint{"https://push.example/v1/abc", "http://localhost:8080/v1/abc"} {
		t.Run(string(endpoint), func(t *testing.T) {
			var s Subscription
			require.NoError(t, json.Unmarshal([]byte(browserJSON(t, string(endpoint))), &s))
			assert.Equal(t, endpoint, s.Endpoint)
			assert.NotEmpty(t, s.Keys.P256dh)
			assert.NotEmpty(t, s.Keys.Auth)
		})
	}
}

func TestSubscriptionRejectsMalformedFields(t *testing.T) {
	const endpoint = "https://push.example/abc"
	for name, c := range map[string]struct{ body, rule string }{
		"relative endpoint": {browserJSON(t, "/v1/abc"), "push endpoint"},
		"ftp endpoint":      {browserJSON(t, "ftp://push.example/abc"), "push endpoint"},
		"missing keys":      {`{"endpoint":"https://push.example/abc"}`, "push subscription needs"},
		"malformed p256dh":  {subscriptionJSON(t, endpoint, "BAAA", make([]byte, authSecretLen)), "push key p256dh"},
		"short auth":        {subscriptionJSON(t, endpoint, newBrowserKey(t), make([]byte, authSecretLen-1)), "push key auth"},
	} {
		t.Run(name, func(t *testing.T) {
			var s Subscription
			assert.ErrorContains(t, json.Unmarshal([]byte(c.body), &s), c.rule)
		})
	}
}
