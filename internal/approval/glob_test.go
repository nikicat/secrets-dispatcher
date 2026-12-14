package approval

import (
	"encoding/json"
	"path"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gopkg.in/yaml.v3"
)

func TestGlobMatches(t *testing.T) {
	assert.True(t, MustGlob("/usr/bin/*").Matches("/usr/bin/git"))
	assert.False(t, MustGlob("/usr/bin/*").Matches("/usr/bin/sub/git"))
	assert.True(t, Glob{}.Matches(""))
	assert.False(t, Glob{}.Matches("x"))
}

func TestGlobDoubleStar(t *testing.T) {
	g := MustGlob("/*/*.git/**")
	assert.True(t, g.Matches("/alice/x.git/info/refs"))
	assert.True(t, g.Matches("/alice/x.git/"))
	assert.False(t, g.Matches("/alice/x/info/refs"))
	assert.True(t, MustGlob("**").Matches("/a/b"))
	assert.True(t, MustGlob("/a/**/c").Matches("/a/b/b/c"))
	assert.False(t, MustGlob("/a/**/c").Matches("/a/b/d"))
}

func TestParseGlob(t *testing.T) {
	_, err := ParseGlob("")
	assert.ErrorIs(t, err, errEmptyGlob)
	_, err = ParseGlob("[")
	assert.ErrorIs(t, err, path.ErrBadPattern)
	_, err = ParseGlob("/a/**/[")
	assert.ErrorIs(t, err, path.ErrBadPattern)
	assert.Panics(t, func() { MustGlob("[") })
}

func TestGlobUnmarshalRejectsMalformed(t *testing.T) {
	var m ProcessMatcher
	require.NoError(t, json.Unmarshal([]byte(`{"exe": "/usr/bin/[gh]it"}`), &m))
	assert.Equal(t, MustGlob("/usr/bin/[gh]it"), m.Exe)

	assert.ErrorIs(t, json.Unmarshal([]byte(`{"exe": "["}`), &m), path.ErrBadPattern)
}

func TestGlobUnmarshalRejectsEmpty(t *testing.T) {
	var m ProcessMatcher
	assert.ErrorIs(t, json.Unmarshal([]byte(`{"exe": ""}`), &m), errEmptyGlob)
}

// Pins the config shape of a rule and the websocket shape of the resolved
// rule: every glob is a string, a list of globs is a list even when config
// spells one, and an unset glob is absent.
func TestRuleRoundTrip(t *testing.T) {
	const yamlText = `name: r
action: deny
client:
    - socket:*
process:
    exe: /usr/bin/*
    unit: app.service
operation:
    - secret.read
params:
    attributes.service:
        - gh*
`
	const jsonText = `{"name":"r","action":"deny","client":["socket:*"],"process":{"exe":"/usr/bin/*","unit":"app.service"},"operation":["secret.read"],"params":{"attributes.service":["gh*"]}}`

	var fromYAML ConfigRule
	require.NoError(t, yaml.Unmarshal([]byte("name: r\naction: deny\nclient: socket:*\nprocess: {exe: /usr/bin/*, unit: app.service}\noperation: secret.read\nparams: {attributes.service: gh*}\n"), &fromYAML))
	out, err := yaml.Marshal(fromYAML)
	require.NoError(t, err)
	assert.Equal(t, yamlText, string(out))

	out, err = json.Marshal(fromYAML.Resolve())
	require.NoError(t, err)
	assert.Equal(t, jsonText, string(out))

	assert.True(t, fromYAML.Process.Exe.Matches("/usr/bin/git"))
	assert.False(t, fromYAML.Process.Name.Matches("git"))
}
