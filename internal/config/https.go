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

// Errors when the listener lacks its address or a file.
func (h *HTTPSConfig) validate() error {
	if h.Listen == "" || h.Cert == "" || h.Key == "" {
		return errors.New("needs listen, cert and key")
	}
	return nil
}

// A certificate that names at least one DNS host.
type ServerCert struct {
	TLS tls.Certificate
	// The certificate's first DNS name, since that is the name a phone can
	// verify (ADR 0025).
	Host string
}

// Reads the certificate and its key. Errors when the files do not hold them,
// or when the certificate names no DNS host.
func (h HTTPSConfig) LoadCert() (ServerCert, error) {
	cert, err := tls.LoadX509KeyPair(h.Cert, h.Key)
	if err != nil {
		return ServerCert{}, fmt.Errorf("load the certificate %s: %w", h.Cert, err)
	}
	if len(cert.Leaf.DNSNames) == 0 {
		return ServerCert{}, fmt.Errorf("the certificate %s names no DNS host", h.Cert)
	}
	return ServerCert{TLS: cert, Host: cert.Leaf.DNSNames[0]}, nil
}
