package config

import (
	"crypto/tls"
	"errors"
	"fmt"
)

// The web UI's HTTPS listener, for browsers on other hosts (ADR 0025). Which
// address it listens on, and who can reach it, is the admin's choice.
type HTTPSConfig struct {
	Listen ListenAddr `yaml:"listen"`
	// The files of the certificate and its key, in PEM.
	Cert string `yaml:"cert"`
	Key  string `yaml:"key"`
}

// Errors when the listener lacks its address or a file. A nil one is valid.
func (h *HTTPSConfig) check() error {
	if h == nil {
		return nil
	}
	if h.Listen == "" || h.Cert == "" || h.Key == "" {
		return errors.New("serve.https needs listen, cert and key")
	}
	return nil
}

// Reads the certificate and its key. Errors when the files do not hold them.
func (h HTTPSConfig) LoadCert() (tls.Certificate, error) {
	cert, err := tls.LoadX509KeyPair(h.Cert, h.Key)
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("load the certificate %s: %w", h.Cert, err)
	}
	return cert, nil
}
