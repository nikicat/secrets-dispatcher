package config

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestHTTPSLoadCertErrorsWithoutTheFiles(t *testing.T) {
	dir := t.TempDir()
	_, err := HTTPSConfig{Cert: dir + "/cert.pem", Key: dir + "/key.pem"}.LoadCert()
	assert.Error(t, err)
}
