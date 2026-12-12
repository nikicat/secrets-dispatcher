package testutil

import (
	"github.com/nikicat/secrets-dispatcher/internal/dbus"
	"github.com/nikicat/secrets-dispatcher/internal/dhcrypto"
)

// How one of the mock's sessions carries secrets: plain when cipher is nil,
// else under the cipher that a DH OpenSession agreed.
type mockSession struct {
	cipher *dhcrypto.Session
}

// Returns a session of the given algorithm and the output that OpenSession
// replies with. Errors with NotSupported for an algorithm the mock lacks, and
// for DH when plainOnly is set.
func newMockSession(algorithm dbus.Algorithm, input dbus.Variant, plainOnly bool) (mockSession, dbus.Variant, *dbus.Error) {
	switch {
	case algorithm == dbus.AlgorithmPlain:
		return mockSession{}, dbus.MakeVariant(""), nil
	case algorithm == dbus.AlgorithmDH && !plainOnly:
		clientPub, ok := input.Value().([]byte)
		if !ok {
			return mockSession{}, dbus.Variant{}, dbus.InvalidSignature.WithMessage("DH OpenSession requires a byte-array public key")
		}
		kp, err := dhcrypto.GenerateKeyPair()
		if err != nil {
			return mockSession{}, dbus.Variant{}, dbus.ErrFailed(err)
		}
		cipher, err := kp.Derive(clientPub)
		if err != nil {
			return mockSession{}, dbus.Variant{}, dbus.NotSupported.WithMessage(err.Error())
		}
		return mockSession{cipher}, dbus.MakeVariant(kp.Public), nil
	}
	return mockSession{}, dbus.Variant{}, dbus.ErrUnsupportedAlgorithm(algorithm)
}

// Returns the item's secret as the session at the given path carries it.
func (s mockSession) encode(path dbus.ObjectPath, item *MockItem) (dbus.Secret, *dbus.Error) {
	secret := dbus.Secret{Session: path, Value: item.Secret, ContentType: item.ContentType}
	if s.cipher == nil {
		return secret, nil
	}
	ciphertext, iv, err := s.cipher.Encrypt(item.Secret)
	if err != nil {
		return dbus.Secret{}, dbus.ErrFailed(err)
	}
	secret.Value, secret.Parameters = ciphertext, iv
	return secret, nil
}

// Returns the value of a secret that a client sent over its session. Errors
// with NoSession when the mock has no such session.
func (m *MockSecretService) decode(secret dbus.Secret) ([]byte, *dbus.Error) {
	m.mu.RLock()
	s, ok := m.sessions[secret.Session]
	m.mu.RUnlock()
	if !ok {
		return nil, dbus.ErrSessionNotFound(secret.Session)
	}
	if s.cipher == nil {
		return secret.Value, nil
	}
	value, err := s.cipher.Decrypt(secret.Parameters, secret.Value)
	if err != nil {
		return nil, dbus.ErrFailed(err)
	}
	return value, nil
}
