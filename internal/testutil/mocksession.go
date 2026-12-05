package testutil

import (
	"github.com/godbus/dbus/v5"

	dbustypes "github.com/nikicat/secrets-dispatcher/internal/dbus"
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
func newMockSession(algorithm dbustypes.Algorithm, input dbus.Variant, plainOnly bool) (mockSession, dbus.Variant, *dbus.Error) {
	switch {
	case algorithm == dbustypes.AlgorithmPlain:
		return mockSession{}, dbus.MakeVariant(""), nil
	case algorithm == dbustypes.AlgorithmDH && !plainOnly:
		clientPub, ok := input.Value().([]byte)
		if !ok {
			return mockSession{}, dbus.Variant{}, dbustypes.InvalidSignature.WithMessage("DH OpenSession requires a byte-array public key")
		}
		kp, err := dhcrypto.GenerateKeyPair()
		if err != nil {
			return mockSession{}, dbus.Variant{}, dbustypes.ErrFailed(err)
		}
		cipher, err := kp.Derive(clientPub)
		if err != nil {
			return mockSession{}, dbus.Variant{}, dbustypes.NotSupported.WithMessage(err.Error())
		}
		return mockSession{cipher}, dbus.MakeVariant(kp.Public), nil
	}
	return mockSession{}, dbus.Variant{}, dbustypes.ErrUnsupportedAlgorithm(algorithm)
}

// Returns the item's secret as the session at the given path carries it.
func (s mockSession) encode(path dbus.ObjectPath, item *MockItem) (dbustypes.Secret, *dbus.Error) {
	secret := dbustypes.Secret{Session: path, Value: item.Secret, ContentType: item.ContentType}
	if s.cipher == nil {
		return secret, nil
	}
	ciphertext, iv, err := s.cipher.Encrypt(item.Secret)
	if err != nil {
		return dbustypes.Secret{}, dbustypes.ErrFailed(err)
	}
	secret.Value, secret.Parameters = ciphertext, iv
	return secret, nil
}

// Returns the value of a secret that a client sent over its session. Errors
// with NoSession when the mock has no such session.
func (m *MockSecretService) decode(secret dbustypes.Secret) ([]byte, *dbus.Error) {
	m.mu.RLock()
	s, ok := m.sessions[secret.Session]
	m.mu.RUnlock()
	if !ok {
		return nil, dbustypes.ErrSessionNotFound(secret.Session)
	}
	if s.cipher == nil {
		return secret.Value, nil
	}
	value, err := s.cipher.Decrypt(secret.Parameters, secret.Value)
	if err != nil {
		return nil, dbustypes.ErrFailed(err)
	}
	return value, nil
}
