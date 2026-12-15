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

// The daemon's VAPID private key (RFC 8292), a P-256 scalar in unpadded
// base64url, as push libraries take it.
type VAPIDKey string

// The VAPID public key that a browser's subscription names as its
// applicationServerKey, an uncompressed P-256 point in unpadded base64url.
type PublicKey string

var b64 = base64.RawURLEncoding

func NewVAPIDKey() (VAPIDKey, error) {
	key, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		return "", err
	}
	return VAPIDKey(b64.EncodeToString(key.Bytes())), nil
}

// Errors when the key is not a P-256 private key.
func (k VAPIDKey) PublicKey() (PublicKey, error) {
	raw, err := b64.DecodeString(string(k))
	if err != nil {
		return "", fmt.Errorf("VAPID key: %w", err)
	}
	key, err := ecdh.P256().NewPrivateKey(raw)
	if err != nil {
		return "", fmt.Errorf("VAPID key: %w", err)
	}
	return PublicKey(b64.EncodeToString(key.PublicKey().Bytes())), nil
}

// The URL of the push service that delivers to one browser.
type Endpoint string

// Errors when text is not an absolute http or https URL.
func (e *Endpoint) UnmarshalText(text []byte) error {
	u, err := url.Parse(string(text))
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
		return fmt.Errorf("push endpoint %q is not an http or https URL", text)
	}
	*e = Endpoint(text)
	return nil
}

// A browser's P-256 key that encrypts what is pushed to it (RFC 8291), in
// unpadded base64url.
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

// The secret that a browser shares with the daemon for its pushes (RFC 8291),
// 16 bytes in unpadded base64url.
type AuthSecret string

// Errors when text is not 16 bytes in base64url.
func (a *AuthSecret) UnmarshalText(text []byte) error {
	raw, err := b64.DecodeString(string(text))
	if err != nil || len(raw) != 16 {
		return fmt.Errorf("push key auth is not 16 bytes in base64url")
	}
	*a = AuthSecret(text)
	return nil
}

// A browser's push subscription, in the JSON that PushSubscription.toJSON
// gives. Every field is required.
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
