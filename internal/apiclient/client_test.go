package apiclient

import (
	"net/url"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// web/src/App.svelte reads the "token" and "request" parameters of these links.
func TestBaseURLWebUILinks(t *testing.T) {
	base := BaseURL("http://127.0.0.1:8484")
	for _, tc := range []struct {
		link, param, value string
	}{
		{base.LoginURL("a.b-c_d"), "token", "a.b-c_d"},
		{base.RequestURL("0123abcd"), "request", "0123abcd"},
	} {
		u, err := url.Parse(tc.link)
		require.NoError(t, err)
		assert.Equal(t, "127.0.0.1:8484", u.Host)
		assert.Equal(t, "/", u.Path)
		assert.Equal(t, tc.value, u.Query().Get(tc.param))
	}
}
