package certdir

import (
	"crypto/sha1" //nolint:gosec // OpenSSL names hashed files by SHA-1
	"encoding/asn1"
	"encoding/binary"
	"strings"
)

// Returns the hash by which OpenSSL names a subject's files (X509_NAME_hash_ex).
func subjectHash(rawSubject []byte) (uint32, error) {
	n, err := parseName(rawSubject)
	if err != nil {
		return 0, err
	}
	canon, err := n.canonical().marshalCanonical()
	if err != nil {
		return 0, err
	}
	sum := sha1.Sum(canon) //nolint:gosec // OpenSSL's choice
	return binary.LittleEndian.Uint32(sum[:4]), nil
}

// Returns the name with each string value in canonical text, as OpenSSL's
// x509_name_canon does. Values that are not strings stay as they are.
func (n rdnSequence) canonical() rdnSequence {
	out := make(rdnSequence, len(n))
	for i, rdn := range n {
		for _, a := range rdn {
			if s, ok := decodeString(a.Value); ok {
				a.Value = utf8String(canonicalText(s))
			}
			out[i] = append(out[i], a)
		}
	}
	return out
}

// Returns the DER of each RDN's set, joined without the sequence around them,
// as OpenSSL hashes a canonical name.
func (n rdnSequence) marshalCanonical() ([]byte, error) {
	var out []byte
	for _, rdn := range n {
		set, err := asn1.Marshal(rdn)
		if err != nil {
			return nil, err
		}
		out = append(out, set...)
	}
	return out, nil
}

// Returns the text with its whitespace trimmed and collapsed and its ASCII
// lowercased, as OpenSSL's asn1_string_canon does.
func canonicalText(s string) string {
	return lowerASCII(strings.Join(strings.FieldsFunc(s, isSpace), " "))
}

func isSpace(r rune) bool { return r == ' ' || (r >= '\t' && r <= '\r') }

func lowerASCII(s string) string {
	return strings.Map(func(r rune) rune {
		if r >= 'A' && r <= 'Z' {
			return r + 'a' - 'A'
		}
		return r
	}, s)
}
