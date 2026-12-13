// Package certdir writes CA certificates into a directory that OpenSSL and Go
// read through SSL_CERT_DIR. Such a directory adds to the system's roots,
// where SSL_CERT_FILE would replace them (ADR 0022).
package certdir

import (
	"crypto/x509"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
)

type Dir string

// Writes the certificates in the PEM data to the directory, and removes the
// certificates it held that are not among them. Errors when the data holds no
// certificate.
func (d Dir) Write(data []byte) error {
	certs, err := decodeCerts(data)
	if err != nil {
		return err
	}
	files, err := name(certs)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(string(d), 0o700); err != nil {
		return err
	}
	for f, cert := range files {
		if err := d.writeFile(f, encodeCert(cert)); err != nil {
			return err
		}
	}
	return d.removeAllBut(slices.Collect(maps.Keys(files)))
}

// A certificate's file name, as `openssl rehash` gives it.
type fileName struct {
	hash uint32
	// Tells apart certificates whose subjects hash alike.
	n int
}

func (f fileName) String() string { return fmt.Sprintf("%08x.%d", f.hash, f.n) }

// Parses a file name. Reports false for a name that is not one.
func parseFileName(s string) (fileName, bool) {
	hash, n, ok := strings.Cut(s, ".")
	h, err := strconv.ParseUint(hash, 16, 32)
	if !ok || err != nil {
		return fileName{}, false
	}
	i, err := strconv.Atoi(n)
	f := fileName{uint32(h), i}
	return f, err == nil && f.String() == s
}

// Returns each certificate by its file name, numbering the ones with one
// subject hash in their order.
func name(certs []*x509.Certificate) (map[fileName]*x509.Certificate, error) {
	files := map[fileName]*x509.Certificate{}
	for _, cert := range certs {
		hash, err := subjectHash(cert.RawSubject)
		if err != nil {
			return nil, err
		}
		f := fileName{hash: hash}
		for files[f] != nil {
			f.n++
		}
		files[f] = cert
	}
	return files, nil
}

func (d Dir) path(f fileName) string { return filepath.Join(string(d), f.String()) }

func (d Dir) writeFile(f fileName, data []byte) error {
	path := d.path(f)
	tmp := fmt.Sprintf("%s.tmp%d", path, os.Getpid())
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// Removes the certificate files that keep does not name. Other files stay.
func (d Dir) removeAllBut(keep []fileName) error {
	held, err := d.certFiles()
	if err != nil {
		return err
	}
	stale := slices.DeleteFunc(held, func(f fileName) bool {
		return slices.Contains(keep, f)
	})
	for _, f := range stale {
		if err := os.Remove(d.path(f)); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	return nil
}

// Returns the names of the certificate files in the directory.
func (d Dir) certFiles() ([]fileName, error) {
	entries, err := os.ReadDir(string(d))
	if err != nil {
		return nil, err
	}
	var files []fileName
	for _, e := range entries {
		if f, ok := parseFileName(e.Name()); ok {
			files = append(files, f)
		}
	}
	return files, nil
}
