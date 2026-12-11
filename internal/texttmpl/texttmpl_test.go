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

func TestJoined(t *testing.T) {
	tmpl := Joined([]Name{"a", "b.c"}, "/")
	assert.Equal(t, `{{index . "a"}}/{{index . "b" "c"}}`, tmpl.String())

	data := Values{}
	data.Set("a", "x")
	data.Set("b.c", "y")
	got, err := tmpl.Render(data, NoLookups{})
	require.NoError(t, err)
	assert.Equal(t, "x/y", got)
}

func TestLabelled(t *testing.T) {
	tmpl := Labelled([]Name{"a", "b.c"})
	assert.Equal(t,
		`{{with (index . "a")}}{{"a"}}: {{oneLine .}}`+"\n"+`{{end}}{{with (index . "b" "c")}}{{"b.c"}}: {{oneLine .}}`+"\n{{end}}",
		tmpl.String())

	data := Values{}
	data.Set("b.c", "two\n  lines")
	got, err := tmpl.Render(data, NoLookups{})
	require.NoError(t, err)
	assert.Equal(t, "b.c: two lines\n", got)
}
