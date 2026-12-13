package certdir

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"math/big"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func newCA(t *testing.T, subject pkix.Name) []byte {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: subject, IsCA: true, BasicConstraintsValid: true,
		NotBefore: time.Now(), NotAfter: time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	require.NoError(t, err)
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

// The hash matches what `openssl x509 -subject_hash` prints.
func TestSubjectHashMatchesOpenSSL(t *testing.T) {
	openssl, err := exec.LookPath("openssl")
	if err != nil {
		t.Skip("no openssl")
	}
	for _, subject := range []pkix.Name{
		{CommonName: "secrets-dispatcher HTTP proxy CA: github"},
		{CommonName: "  Mixed   CASE\tName  ", Organization: []string{"Acme Inc."}, Country: []string{"DE"}},
	} {
		data := newCA(t, subject)
		cmd := exec.Command(openssl, "x509", "-noout", "-subject_hash")
		cmd.Stdin = strings.NewReader(string(data))
		want, err := cmd.Output()
		require.NoError(t, err)
		block, _ := pem.Decode(data)
		cert, err := x509.ParseCertificate(block.Bytes)
		require.NoError(t, err)
		got, err := subjectHash(cert.RawSubject)
		require.NoError(t, err)
		assert.Equal(t, strings.TrimSpace(string(want)), fmt.Sprintf("%08x", got), subject.String())
	}
}

func TestWriteReplacesWhatTheDirectoryHeld(t *testing.T) {
	d := Dir(filepath.Join(t.TempDir(), "certs"))
	a := newCA(t, pkix.Name{CommonName: "a"})
	b := newCA(t, pkix.Name{CommonName: "b"})
	require.NoError(t, d.Write(append(a, b...)))
	assert.Len(t, names(t, d), 2)

	require.NoError(t, d.Write(b))
	got := names(t, d)
	require.Len(t, got, 1)
	data, err := os.ReadFile(filepath.Join(string(d), got[0]))
	require.NoError(t, err)
	assert.Equal(t, b, data)
}

func TestWriteNumbersSameSubjects(t *testing.T) {
	d := Dir(t.TempDir())
	require.NoError(t, d.Write(append(newCA(t, pkix.Name{CommonName: "x"}), newCA(t, pkix.Name{CommonName: "X"})...)))
	got := names(t, d)
	require.Len(t, got, 2)
	assert.Equal(t, strings.TrimSuffix(got[0], ".0"), strings.TrimSuffix(got[1], ".1"))
}

func TestFileNameRoundTrips(t *testing.T) {
	f := fileName{0x3da889a5, 1}
	got, ok := parseFileName(f.String())
	assert.True(t, ok)
	assert.Equal(t, f, got)
	for _, s := range []string{"3da889a5", "3DA889A5.0", "3da889a5.0.tmp1", "da889a5.0", "3da889a5.x", "README"} {
		_, ok := parseFileName(s)
		assert.False(t, ok, s)
	}
}

func TestWriteLeavesOtherFiles(t *testing.T) {
	d := Dir(t.TempDir())
	require.NoError(t, os.WriteFile(filepath.Join(string(d), "README"), nil, 0o600))
	require.NoError(t, d.Write(newCA(t, pkix.Name{CommonName: "a"})))
	assert.Contains(t, names(t, d), "README")
}

func TestWriteNeedsACertificate(t *testing.T) {
	assert.Error(t, Dir(t.TempDir()).Write([]byte("not pem")))
}

func names(t *testing.T, d Dir) []string {
	t.Helper()
	entries, err := os.ReadDir(string(d))
	require.NoError(t, err)
	var out []string
	for _, e := range entries {
		out = append(out, e.Name())
	}
	return out
}
