package config_test

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/nikicat/secrets-dispatcher/internal/config"
	"github.com/nikicat/secrets-dispatcher/internal/config/configtest"
)

func TestHTTPSLoadCertErrorsWithoutTheFiles(t *testing.T) {
	dir := t.TempDir()
	_, err := config.HTTPSConfig{Cert: config.PEMFile(dir + "/cert.pem"), Key: config.PEMFile(dir + "/key.pem")}.LoadCert()
	assert.Error(t, err)
}

func TestHTTPSLoadCertTakesTheFirstDNSNameAsHost(t *testing.T) {
	cert, err := configtest.WriteCert(t, "first.example", "second.example").LoadCert()
	require.NoError(t, err)
	assert.Equal(t, "first.example", cert.Host)
}

func TestHTTPSLoadCertErrorsWithoutADNSName(t *testing.T) {
	_, err := configtest.WriteCert(t).LoadCert()
	assert.ErrorContains(t, err, "names no DNS host")
}
