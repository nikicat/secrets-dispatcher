package certdir

import (
	"encoding/asn1"
	"encoding/binary"
	"fmt"
	"unicode/utf16"
)

type rdnSequence []rdnSET

// Named so that encoding/asn1 reads it as a SET OF, and sorts it when marshalling.
type rdnSET []attribute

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
	var n rdnSequence
	rest, err := asn1.Unmarshal(raw, &n)
	if err != nil {
		return nil, err
	}
	if len(rest) > 0 {
		return nil, fmt.Errorf("name: %d trailing bytes", len(rest))
	}
	return n, nil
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
