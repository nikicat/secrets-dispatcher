package approval

import (
	"maps"
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gopkg.in/yaml.v3"
)

// Every built-in operation has default templates, and each reads only its
// operation's values.
func TestDefaultTemplates(t *testing.T) {
	assert.Equal(t, slices.Sorted(maps.Keys(builtinValues)), slices.Sorted(maps.Keys(defaultTemplates)))
	var ts OperationTemplates
	require.NoError(t, yaml.Unmarshal(defaultTemplatesYAML, &ts))
}

// A config's template replaces the default's, and one that fails or makes only
// whitespace gives way to it.
func TestOperationTemplatesOverride(t *testing.T) {
	var ts OperationTemplates
	require.NoError(t, yaml.Unmarshal([]byte(`
ssh.sign:
  action: '{{with .comment}}Sign with {{.}}{{end}}'
  description: ' '
gpg.sign.commit:
  target: '{{.repo}} ({{.author}})'
`), &ts))
	ssh := SSHSignPayload{Fingerprint: "SHA256:x", Comment: "laptop", Destination: "host"}
	assert.Equal(t, Text{NewAction("Sign with laptop"), NewTargetName("laptop"), DescriptionOf("Key: SHA256:x\nHost: host")}, ssh.text(ts))

	empty := SSHSignPayload{Fingerprint: "SHA256:x"}
	assert.Equal(t, NewAction("SSH sign"), empty.text(ts).Action, "a template that makes only whitespace gives way")

	merged := ts.WithDefaults()
	assert.Equal(t, defaultTemplates[OperationSSHSign].Target, merged[OperationSSHSign].Target)
	assert.Equal(t, "{{with .comment}}Sign with {{.}}{{end}}", merged[OperationSSHSign].Action.String())
	assert.Equal(t, "Sign commit", merged[OperationGPGSignCommit].Action.String())
}

func TestOperationTemplatesErrors(t *testing.T) {
	for name, text := range map[string]string{
		"unknown operation":    "gpg.sign:\n  action: x\n",
		"unknown value":        "ssh.sign:\n  target: '{{.repo}}'\n",
		"a lookup":             "ssh.sign:\n  target: '{{lookup \"x\" .host}}'\n",
		"an unquoted lookup":   "ssh.sign:\n  target: '{{lookup .host}}'\n",
		"unknown key":          "ssh.sign:\n  summary: x\n",
		"unknown item field":   "secret.read:\n  target: '{{range .items}}{{.nope}}{{end}}'\n",
		"a string as a number": "gpg.sign.commit:\n  target: '{{plural .repo \"a\" \"b\"}}'\n",
	} {
		t.Run(name, func(t *testing.T) {
			var ts OperationTemplates
			dec := yaml.NewDecoder(strings.NewReader(text))
			dec.KnownFields(true)
			assert.Error(t, dec.Decode(&ts))
		})
	}
}
