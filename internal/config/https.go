package config

import (
	"crypto/tls"
	"errors"
	"fmt"
	"path/filepath"
)

// The web UI's HTTPS listener, for browsers on other hosts (ADR 0025). Which
// address it listens on, and who can reach it, is the admin's choice.
type HTTPSConfig struct {
	Listen HTTPSAddr `yaml:"listen"`
	Cert   PEMFile   `yaml:"cert"`
	Key    PEMFile   `yaml:"key"`
}

// A PEM file's absolute path, so the daemon's working directory never matters.
type PEMFile string

// Parses a PEM file's path. Errors when text is a relative path.
func (f *PEMFile) UnmarshalText(text []byte) error {
	v := PEMFile(text)
	if v != "" && !filepath.IsAbs(string(v)) {
		return fmt.Errorf("PEM file must be an absolute path: %q", v)
	}
	*f = v
	return nil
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
	cert, err := tls.LoadX509KeyPair(string(h.Cert), string(h.Key))
	if err != nil {
		return ServerCert{}, fmt.Errorf("load the certificate %s: %w", h.Cert, err)
	}
	if len(cert.Leaf.DNSNames) == 0 {
		return ServerCert{}, fmt.Errorf("the certificate %s names no DNS host", h.Cert)
	}
	return ServerCert{TLS: cert, Host: cert.Leaf.DNSNames[0]}, nil
}
