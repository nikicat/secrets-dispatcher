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
	pub, err := key.PublicKey()
	require.NoError(t, err)
	raw, err := b64.DecodeString(string(pub))
	require.NoError(t, err)
	assert.Len(t, raw, 65)
	assert.Equal(t, byte(4), raw[0])
}

func TestVAPIDPublicKeyErrorsOnAMalformedKey(t *testing.T) {
	_, err := VAPIDKey("not base64!").PublicKey()
	assert.Error(t, err)
}

// Returns a subscription's JSON with a fresh browser key, as a browser sends it.
func browserJSON(t *testing.T, endpoint string) string {
	t.Helper()
	key, err := ecdh.P256().GenerateKey(rand.Reader)
	require.NoError(t, err)
	auth := make([]byte, 16)
	_, _ = rand.Read(auth)
	out, err := json.Marshal(map[string]any{"endpoint": endpoint, "keys": map[string]string{
		"p256dh": b64.EncodeToString(key.PublicKey().Bytes()), "auth": b64.EncodeToString(auth)}})
	require.NoError(t, err)
	return string(out)
}

func TestSubscriptionParsesABrowsersJSON(t *testing.T) {
	var s Subscription
	require.NoError(t, json.Unmarshal([]byte(browserJSON(t, "https://push.example/v1/abc")), &s))
	assert.Equal(t, Endpoint("https://push.example/v1/abc"), s.Endpoint)
	assert.NotEmpty(t, s.Keys.P256dh)
	assert.NotEmpty(t, s.Keys.Auth)
}

func TestSubscriptionRejectsMalformedFields(t *testing.T) {
	for name, body := range map[string]string{
		"relative endpoint": browserJSON(t, "/v1/abc"),
		"ftp endpoint":      browserJSON(t, "ftp://push.example/abc"),
		"missing keys":      `{"endpoint":"https://push.example/abc"}`,
		"short auth":        `{"endpoint":"https://push.example/abc","keys":{"p256dh":"BAAA","auth":"AAAA"}}`,
	} {
		t.Run(name, func(t *testing.T) {
			var s Subscription
			assert.Error(t, json.Unmarshal([]byte(body), &s))
		})
	}
}
