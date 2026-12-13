package certdir

import (
	"bytes"
	"encoding/asn1"
	"encoding/binary"
	"fmt"
	"slices"
	"unicode/utf16"
)

// A distinguished name: its RDNs in order, each a set of attributes.
type rdnSequence [][]attribute

type attribute struct {
	Type  asn1.ObjectIdentifier
	Value asn1.RawValue
}

// The universal tags that encoding/asn1 has no constant for.
const (
	tagVisibleString   = 26
	tagUniversalString = 28
)

func parseName(raw []byte) (rdnSequence, error) {
	var sets []asn1.RawValue
	rest, err := asn1.Unmarshal(raw, &sets)
	if err != nil {
		return nil, err
	}
	if len(rest) > 0 {
		return nil, fmt.Errorf("name: %d trailing bytes", len(rest))
	}
	n := make(rdnSequence, len(sets))
	for i, set := range sets {
		for content := set.Bytes; len(content) > 0; {
			var a attribute
			if content, err = asn1.Unmarshal(content, &a); err != nil {
				return nil, err
			}
			n[i] = append(n[i], a)
		}
	}
	return n, nil
}

// Returns the DER of each RDN's set, joined, without the sequence around them,
// as OpenSSL hashes a canonical name.
func (n rdnSequence) marshalCanonical() ([]byte, error) {
	var out []byte
	for _, rdn := range n {
		var members [][]byte
		for _, a := range rdn {
			member, err := asn1.Marshal(a)
			if err != nil {
				return nil, err
			}
			members = append(members, member)
		}
		slices.SortFunc(members, bytes.Compare)
		set, err := asn1.Marshal(asn1.RawValue{Tag: asn1.TagSet, IsCompound: true, Bytes: bytes.Join(members, nil)})
		if err != nil {
			return nil, err
		}
		out = append(out, set...)
	}
	return out, nil
}

// Returns the text of a string value. Reports false for a value that is not
// one of the string types that OpenSSL makes canonical.
func decodeString(v asn1.RawValue) (string, bool) {
	if v.Class != asn1.ClassUniversal {
		return "", false
	}
	switch v.Tag {
	case asn1.TagUTF8String, asn1.TagPrintableString, asn1.TagIA5String, tagVisibleString:
		return string(v.Bytes), true
	case asn1.TagT61String:
		return latin1(v.Bytes), true
	case asn1.TagBMPString:
		return bmp(v.Bytes), true
	case tagUniversalString:
		return universal(v.Bytes), true
	}
	return "", false
}

func utf8String(s string) asn1.RawValue {
	return asn1.RawValue{Tag: asn1.TagUTF8String, Bytes: []byte(s)}
}

func latin1(b []byte) string {
	r := make([]rune, len(b))
	for i, c := range b {
		r[i] = rune(c)
	}
	return string(r)
}

func bmp(b []byte) string {
	u := make([]uint16, len(b)/2)
	for i := range u {
		u[i] = binary.BigEndian.Uint16(b[2*i:])
	}
	return string(utf16.Decode(u))
}

func universal(b []byte) string {
	r := make([]rune, len(b)/4)
	for i := range r {
		r[i] = rune(binary.BigEndian.Uint32(b[4*i:]))
	}
	return string(r)
}
