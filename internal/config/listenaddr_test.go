package config

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestListenAddrUnmarshalText(t *testing.T) {
	for _, tc := range []struct {
		value string
		ok    bool
	}{
		{"127.0.0.1:8484", true},
		{"localhost:0", true},
		{"[::1]:8484", true},
		{"8484", false},
		{"http://127.0.0.1:8484", false},
	} {
		var a ListenAddr
		err := a.UnmarshalText([]byte(tc.value))
		if !tc.ok {
			assert.Error(t, err, tc.value)
			continue
		}
		require.NoError(t, err, tc.value)
		assert.Equal(t, ListenAddr(tc.value), a)
	}
}

// An empty listen: key is how a marshalled Config spells an unset address.
func TestListenAddrUnmarshalEmptyIsUnset(t *testing.T) {
	var a ListenAddr
	require.NoError(t, a.UnmarshalText(nil))
	assert.Equal(t, ListenAddr(""), a)
}

func TestHTTPSAddrUnmarshalText(t *testing.T) {
	var a HTTPSAddr
	require.NoError(t, a.UnmarshalText([]byte("100.64.0.1:8443")))
	assert.Equal(t, HTTPSAddr("100.64.0.1:8443"), a)
	assert.Error(t, a.UnmarshalText([]byte("8443")))
}
