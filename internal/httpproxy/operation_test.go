package httpproxy

import (
	"encoding/json"
	"net/http"
	"strings"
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

// Returns the operations that the YAML list declares, and panics when the
// list does not load.
func mustOperations(text string) []Operation {
	var ops []Operation
	if err := yaml.Unmarshal([]byte(text), &ops); err != nil {
		panic(err)
	}
	return ops
}

// Returns what an HTTP request runs among the operations, as the proxy finds
// it.
func run(t *testing.T, ops []Operation, method, target, contentType, body string) ([]invocation, error) {
	set, err := protocolsOf(ops)
	require.NoError(t, err)
	req, err := http.NewRequest(method, target, strings.NewReader(body))
	require.NoError(t, err)
	req.Header.Set("Content-Type", contentType)
	r, err := newHTTPRequest(req)
	require.NoError(t, err)
	return set.invocations(r)
}

// A JSON body is compacted and a form becomes an object; other bodies have no
// JSON.
func TestHTTPRequestJSON(t *testing.T) {
	asJSON := func(contentType, body string) json.RawMessage {
		req, err := http.NewRequest("POST", "https://api.github.com/", strings.NewReader(body))
		require.NoError(t, err)
		req.Header.Set("Content-Type", contentType)
		r, err := newHTTPRequest(req)
		require.NoError(t, err)
		return r.json()
	}
	assert.JSONEq(t, `{"a":"1","b":["2","3"]}`, string(asJSON("application/x-www-form-urlencoded", "a=1&b=2&b=3")))
	assert.Equal(t, `{"query":"q"}`, string(asJSON("application/json; charset=utf-8", `{ "query": "q" }`)))
	assert.Nil(t, asJSON("application/x-git-receive-pack-request", "0000"))
	assert.Nil(t, asJSON("application/json", "{"))
	assert.Nil(t, asJSON("application/json", ""))
}

// A plain operation runs a request with its method, on its host if it names
// one, at a path its template matches.
func TestPlainOperationMatches(t *testing.T) {
	ops := mustOperations(`[{name: issues.comment, request: {method: POST, host: api.github.com, path: "/repos/{owner}/{repo}/issues/{number}/comments"}, show: [body]}]`)
	assert.Equal(t, approval.OperationName("issues.comment"), ops[0].Name)
	assert.Equal(t, []approval.FieldPath{"body"}, ops[0].Show)

	const url = "https://api.github.com/repos/alice/x/issues/12/comments"
	invs, err := run(t, ops, "POST", url, "application/json", `{"body":"hi"}`)
	require.NoError(t, err)
	assert.Len(t, invs[0].params, 3)
	assert.Equal(t, approval.ShownFields{{Path: "body", Value: []byte(`"hi"`)}}, invs[0].shown)
	_, err = run(t, ops, "GET", url, "", "")
	assert.ErrorAs(t, err, &noOperationError{}, "another method")
	_, err = run(t, ops, "POST", "https://github.com/repos/alice/x/issues/12/comments", "", "")
	assert.ErrorAs(t, err, &noOperationError{}, "another host")
}

// The first operation that a request matches is the one it is.
func TestFirstMatchingOperationDecides(t *testing.T) {
	ops := mustOperations(`
- {name: user.repos, request: {method: GET, path: /user/repos}}
- {name: repos.list, request: {method: GET, path: "/{owner}/repos"}}
`)
	invs, err := run(t, ops, "GET", "https://github.com/user/repos", "", "")
	require.NoError(t, err)
	assert.Equal(t, approval.OperationName("user.repos"), invs[0].op.Name)
	_, err = run(t, ops, "GET", "https://github.com/user", "", "")
	assert.ErrorAs(t, err, &noOperationError{})
}

// The config spells each operation back as it read it.
func TestOperationYAMLRoundTrip(t *testing.T) {
	ops := mustOperations(`
- {name: issues.addComment, request: {host: api.github.com, graphql: {mutation: addComment}}, show: [input.body]}
- {name: git.push, request: {path: "/{owner}/{repo}/git-receive-pack", git: push}}
- {name: user.get, request: {method: GET, path: /user}}
`)
	out, err := yaml.Marshal(ops)
	require.NoError(t, err)
	again := mustOperations(string(out))
	require.Len(t, again, len(ops))
	for i := range ops {
		assert.Equal(t, ops[i].Name, again[i].Name)
		assert.Equal(t, ops[i].URL, again[i].URL)
		assert.Equal(t, ops[i].Show, again[i].Show)
		assert.Equal(t, ops[i].protocol, again[i].protocol)
	}
}

// An operation fails to load when its request names no protocol key or
// several, or when its protocol does not read the key's value.
func TestOperationRejects(t *testing.T) {
	for text, want := range map[string]string{
		`{name: a, request: {method: POST, git: push}}`:          "must name one of [git graphql method], and names [git method]",
		`{name: a, request: {host: github.com}}`:                 "must name one of",
		`{name: a, request: {other: x}}`:                         "names no protocol",
		`{name: a, request: {graphql: {query: a, mutation: b}}}`: "one operation type",
		`{name: a, request: {graphql: {}}}`:                      "one operation type",
		`{name: a, request: {method: GET}}`:                      "no path",
		`{name: a, request: {method: get, path: /}}`:             "not in upper case",
		`{name: a, request: {method: , path: /}}`:                "no method",
		`{name: a, request: {git: pull}}`:                        "unknown git service",
		`{name: a, request: {graphql: {read: a}}}`:               "unknown GraphQL operation type",
	} {
		var op Operation
		assert.ErrorContains(t, yaml.Unmarshal([]byte(text), &op), want, text)
	}
}

// An operation shows the body fields it names that the body has.
func TestOperationShowsBodyFields(t *testing.T) {
	op := Operation{Show: []approval.FieldPath{"input.body", "missing"}}
	assert.Equal(t, approval.ShownFields{{Path: "input.body", Value: []byte(`"hi"`)}}, op.shown([]byte(`{"input":{"body":"hi"}}`)))
	assert.Empty(t, op.shown(nil))
}

func pathTemplate(s string) PathTemplate {
	var t PathTemplate
	if err := t.UnmarshalText([]byte(s)); err != nil {
		panic(err)
	}
	return t
}
