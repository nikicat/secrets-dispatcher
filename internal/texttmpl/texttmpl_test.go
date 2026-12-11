package texttmpl

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestCallsLookup(t *testing.T) {
	for text, want := range map[string]bool{
		"":                           false,
		"{{.owner}}/{{.repo}}":       false,
		`{{lookup "user" .id}}`:      true,
		"{{lookup .id}}":             true,
		"{{.id | lookup}}":           true,
		`{{if .x}}{{lookup}}{{end}}`: true,
	} {
		tmpl, err := Parse(text)
		require.NoError(t, err)
		assert.Equal(t, want, tmpl.CallsLookup(), text)
	}
}
