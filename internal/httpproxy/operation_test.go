package httpproxy

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gopkg.in/yaml.v3"

	"github.com/nikicat/secrets-dispatcher/internal/approval"
)

// A path template matches a path with the same literal segments, and gives
// each {name} segment as a parameter in the template's order.
func TestPathTemplateMatches(t *testing.T) {
	tmpl := pathTemplate("/repos/{owner}/{repo}/issues")
	params, ok := tmpl.match("/repos/alice/x/issues")
	require.True(t, ok)
	assert.Equal(t, approval.Params{{Name: "owner", Values: []string{"alice"}}, {Name: "repo", Values: []string{"x"}}}, params)

	for _, path := range []string{"/repos/alice/x", "/repos/alice/x/issues/1", "/repos/alice/x/pulls", "/repos//x/issues", "repos/alice/x/issues"} {
		_, ok := tmpl.match(path)
		assert.False(t, ok, path)
	}
	_, ok = pathTemplate("/").match("/")
	assert.True(t, ok)
}

// A path template fails to load unless it starts with a slash and each brace
// is a whole {name} segment with a name used once.
func TestPathTemplateRejects(t *testing.T) {
	for text, want := range map[string]string{
		"repos/{owner}":          "does not start with /",
		"/repos/x{owner}":        "must be a whole {name}",
		"/repos/{owner}/{owner}": "appears twice",
		"/repos/{1owner}":        "invalid parameter name",
	} {
		var tmpl PathTemplate
		assert.ErrorContains(t, tmpl.UnmarshalText([]byte(text)), want, text)
	}
}

// An operation's request pattern names its method, an optional host of the
// API, and its path; the config spells it as YAML.
func TestOperationYAML(t *testing.T) {
	var op Operation
	require.NoError(t, yaml.Unmarshal([]byte(`{name: issues.comment, request: {method: POST, host: api.github.com, path: "/repos/{owner}/{repo}/issues/{number}/comments"}, show: [body]}`), &op))
	assert.Equal(t, approval.OperationName("issues.comment"), op.Name)
	assert.Equal(t, []approval.FieldPath{"body"}, op.Show)

	params, ok := op.Request.match("POST", approval.NewHTTPHost("api.github.com"), "/repos/alice/x/issues/12/comments")
	require.True(t, ok)
	assert.Len(t, params, 3)
	_, ok = op.Request.match("GET", approval.NewHTTPHost("api.github.com"), "/repos/alice/x/issues/12/comments")
	assert.False(t, ok, "another method")
	_, ok = op.Request.match("POST", approval.NewHTTPHost("github.com"), "/repos/alice/x/issues/12/comments")
	assert.False(t, ok, "another host")

	out, err := yaml.Marshal(op)
	require.NoError(t, err)
	assert.Contains(t, string(out), "path: /repos/{owner}/{repo}/issues/{number}/comments")
}

// The first operation that a request matches is the one it is.
func TestFirstMatchingOperationDecides(t *testing.T) {
	api := APIConfig{Operations: []Operation{operation("user.repos", "GET", "/user/repos"), operation("repos.list", "GET", "/{owner}/repos")}}
	op, _, ok := api.operation("GET", approval.NewHTTPHost("github.com"), "/user/repos")
	require.True(t, ok)
	assert.Equal(t, approval.OperationName("user.repos"), op.Name)
	_, _, ok = api.operation("GET", approval.NewHTTPHost("github.com"), "/user")
	assert.False(t, ok)
}

// An operation shows the body fields it names that the body has.
func TestOperationShowsBodyFields(t *testing.T) {
	op := Operation{Show: []approval.FieldPath{"input.body", "missing"}}
	assert.Equal(t, []approval.ShownField{{Path: "input.body", Value: []byte(`"hi"`)}}, op.shown([]byte(`{"input":{"body":"hi"}}`)))
	assert.Empty(t, op.shown(nil))
}
