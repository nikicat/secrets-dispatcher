// Package configtest builds configs for tests.
package configtest

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/nikicat/secrets-dispatcher/internal/config"
)

// Writes a self-signed certificate for the given DNS names, and its key, into
// a temporary directory. Returns the config that serves them on a free port of
// 127.0.0.1.
func WriteCert(t *testing.T, names ...string) config.HTTPSConfig {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()),
		Subject:      pkix.Name{CommonName: "test"},
		DNSNames:     names,
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	require.NoError(t, err)
	keyDER, err := x509.MarshalECPrivateKey(key)
	require.NoError(t, err)
	dir := t.TempDir()
	https := config.HTTPSConfig{
		Listen: "127.0.0.1:0",
		Cert:   config.PEMFile(filepath.Join(dir, "cert.pem")),
		Key:    config.PEMFile(filepath.Join(dir, "key.pem")),
	}
	require.NoError(t, os.WriteFile(string(https.Cert), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600))
	require.NoError(t, os.WriteFile(string(https.Key), pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}), 0o600))
	return https
}
