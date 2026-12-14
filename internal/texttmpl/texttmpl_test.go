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
	tmpl := Labelled([]LabelledName{{Label: "A", Name: "a"}, {Label: "C", Name: "b.c"}})
	assert.Equal(t,
		`{{with (index . "a")}}{{"A"}}: {{oneLine .}}`+"\n"+`{{end}}{{with (index . "b" "c")}}{{"C"}}: {{oneLine .}}`+"\n{{end}}",
		tmpl.String())

	data := Values{}
	data.Set("b.c", "two\n  lines")
	got, err := tmpl.Render(data, NoLookups{})
	require.NoError(t, err)
	assert.Equal(t, "C: two lines\n", got)
}

// A template calls the definitions, its own definition wins, and the check
// reads into each one it calls.
func TestWith(t *testing.T) {
	defs, err := Parse(`{{define "name"}}{{.first}}{{end}}{{define "own"}}theirs{{end}}`)
	require.NoError(t, err)
	tmpl, err := Parse(`{{define "own"}}mine{{end}}{{template "name" .user}} {{template "own"}}`)
	require.NoError(t, err)
	tmpl = tmpl.With(defs)

	text, err := tmpl.Render(Values{"user": Values{"first": "Alice"}}, NoLookups{})
	require.NoError(t, err)
	assert.Equal(t, "Alice mine", text)
	assert.Equal(t, `{{define "own"}}mine{{end}}{{template "name" .user}} {{template "own"}}`, tmpl.String())
	assert.NoError(t, tmpl.Check("t", Values{"user": Values{"first": ""}}))
	assert.ErrorContains(t, tmpl.Check("t", Values{"user": Values{"last": ""}}), "first")
}
