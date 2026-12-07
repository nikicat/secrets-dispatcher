package httpproxy

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"slices"
	"strings"
	"time"

	"github.com/nikicat/secrets-dispatcher/internal/approval"
)

// A CA certificate and its key, PEM-encoded in one blob, as the backend
// stores it (ADR 0014).
type CAPEM []byte

const pemType = "application/x-pem-file"

// Returns a new CA for the API. The CA signs only for the given hosts and
// their subdomains, and is valid for ten years (ADR 0014).
func NewCA(api approval.HTTPAPIName, hosts []approval.HTTPHost) (CAPEM, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return nil, err
	}
	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: labelPrefix + ": " + string(api)},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.AddDate(10, 0, 0),
		IsCA:                  true,
		BasicConstraintsValid: true,
		MaxPathLenZero:        true,
		KeyUsage:              x509.KeyUsageCertSign,
	}
	constrain(tmpl, hosts)
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return nil, err
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, err
	}
	out := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	return append(out, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})...), nil
}

// Returns the CA that the blob holds.
func (p CAPEM) Certificate() (tls.Certificate, error) {
	return tls.X509KeyPair(p, p)
}

// Returns the CA that the blob holds, for reuse with the hosts. Errors when the
// blob holds no CA, and as checkScope does.
func (p CAPEM) certificateFor(hosts []approval.HTTPHost) (tls.Certificate, error) {
	ca, err := p.Certificate()
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("the stored CA does not parse: %w", err)
	}
	if err := checkScope(ca.Leaf, hosts); err != nil {
		return tls.Certificate{}, err
	}
	return ca, nil
}

// Sets critical name constraints on c that permit the hosts and exclude every
// other name (ADR 0014).
func constrain(c *x509.Certificate, hosts []approval.HTTPHost) {
	c.PermittedDNSDomainsCritical = true
	for _, h := range slices.SortedFunc(slices.Values(hosts), func(a, b approval.HTTPHost) int { return strings.Compare(a.String(), b.String()) }) {
		ip := net.ParseIP(h.String())
		switch {
		case ip == nil:
			c.PermittedDNSDomains = append(c.PermittedDNSDomains, h.String())
		case ip.To4() != nil:
			c.PermittedIPRanges = append(c.PermittedIPRanges, &net.IPNet{IP: ip.To4(), Mask: net.CIDRMask(32, 32)})
		default:
			c.PermittedIPRanges = append(c.PermittedIPRanges, &net.IPNet{IP: ip, Mask: net.CIDRMask(128, 128)})
		}
	}
	// A constraint limits only its own name type, so a type with no host is
	// excluded outright. The empty DNS constraint matches every DNS name.
	if len(c.PermittedIPRanges) == 0 {
		c.ExcludedIPRanges = []*net.IPNet{
			{IP: net.IPv4zero.To4(), Mask: net.CIDRMask(0, 32)},
			{IP: net.IPv6zero, Mask: net.CIDRMask(0, 128)},
		}
	}
	if len(c.PermittedDNSDomains) == 0 {
		c.ExcludedDNSDomains = []string{""}
	}
}

// Errors when the CA's name constraints differ from those that NewCA sets for
// the hosts, as when the hosts changed since the CA was made (ADR 0014).
func checkScope(ca *x509.Certificate, hosts []approval.HTTPHost) error {
	var want x509.Certificate
	constrain(&want, hosts)
	scope := func(c *x509.Certificate) string {
		return fmt.Sprint(c.PermittedDNSDomainsCritical, c.PermittedDNSDomains, c.ExcludedDNSDomains, c.PermittedIPRanges, c.ExcludedIPRanges)
	}
	if scope(ca) != scope(&want) {
		return fmt.Errorf("the CA is not made for exactly the hosts %v; make a new one", hosts)
	}
	return nil
}
