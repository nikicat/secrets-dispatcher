// Package push holds what Web Push needs from a browser and from the daemon,
// so that a browser on another host learns of a new request (ADR 0025).
package push

import (
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/url"
)

// The daemon's VAPID private key (RFC 8292), a P-256 scalar. VAPID signs a
// JWT with it on each push request.
type VAPIDKey struct{ key *ecdh.PrivateKey }

// The public half of a VAPIDKey, an uncompressed P-256 point. A browser's
// subscription names it as its applicationServerKey.
type VAPIDPublicKey string

// Every key and secret here is unpadded base64url, as RFC 8291 and RFC 8292
// spell them.
var b64 = base64.RawURLEncoding

func NewVAPIDKey() (VAPIDKey, error) {
	key, err := ecdh.P256().GenerateKey(rand.Reader)
	return VAPIDKey{key}, err
}

func (k VAPIDKey) PublicKey() VAPIDPublicKey {
	return VAPIDPublicKey(b64.EncodeToString(k.key.PublicKey().Bytes()))
}

// Returns the private key in base64url, as the key file and webpush-go hold it.
func (k VAPIDKey) PrivateKeyText() string {
	return b64.EncodeToString(k.key.Bytes())
}

func (k VAPIDKey) MarshalText() ([]byte, error) {
	return []byte(k.PrivateKeyText()), nil
}

// Errors when text is not a P-256 private key.
func (k *VAPIDKey) UnmarshalText(text []byte) error {
	raw, err := b64.DecodeString(string(text))
	var key *ecdh.PrivateKey
	if err == nil {
		key, err = ecdh.P256().NewPrivateKey(raw)
	}
	if err != nil {
		return fmt.Errorf("VAPID key: %w", err)
	}
	k.key = key
	return nil
}

// The URL of the push service that delivers to one browser.
type Endpoint string

// Errors when text is not an absolute https or http URL. Plain http lets the
// e2e test's fake push service run without TLS (.tasks/r1t4w-push-e2e.md).
func (e *Endpoint) UnmarshalText(text []byte) error {
	u, err := url.Parse(string(text))
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
		return fmt.Errorf("push endpoint %q is not an http or https URL", text)
	}
	*e = Endpoint(text)
	return nil
}

// A browser's P-256 key that encrypts what is pushed to it (RFC 8291).
type BrowserKey string

// Errors when text is not an uncompressed P-256 point.
func (k *BrowserKey) UnmarshalText(text []byte) error {
	raw, err := b64.DecodeString(string(text))
	if err == nil {
		_, err = ecdh.P256().NewPublicKey(raw)
	}
	if err != nil {
		return fmt.Errorf("push key p256dh: %w", err)
	}
	*k = BrowserKey(text)
	return nil
}

// The secret that a browser shares with the daemon for its pushes (RFC 8291).
type AuthSecret string

// The length of an auth secret in bytes.
const authSecretLen = 16

// Errors when text does not decode to authSecretLen bytes.
func (a *AuthSecret) UnmarshalText(text []byte) error {
	raw, err := b64.DecodeString(string(text))
	if err != nil || len(raw) != authSecretLen {
		return fmt.Errorf("push key auth is not %d bytes in base64url", authSecretLen)
	}
	*a = AuthSecret(text)
	return nil
}

// A browser's push subscription, in the JSON that PushSubscription.toJSON
// gives.
type Subscription struct {
	Endpoint Endpoint `json:"endpoint"`
	Keys     Keys     `json:"keys"`
}

type Keys struct {
	P256dh BrowserKey `json:"p256dh"`
	Auth   AuthSecret `json:"auth"`
}

// Errors when a field is missing or malformed.
func (s *Subscription) UnmarshalJSON(data []byte) error {
	type plain Subscription
	var p plain
	if err := json.Unmarshal(data, &p); err != nil {
		return err
	}
	if p.Endpoint == "" || p.Keys.P256dh == "" || p.Keys.Auth == "" {
		return fmt.Errorf("push subscription needs endpoint, keys.p256dh and keys.auth")
	}
	*s = Subscription(p)
	return nil
}
