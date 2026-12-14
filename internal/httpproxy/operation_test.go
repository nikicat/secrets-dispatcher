package httpproxy

import (
	"encoding/json"
	"net/http"
	"reflect"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gopkg.in/yaml.v3"

	"github.com/nikicat/secrets-dispatcher/internal/approval"
	"github.com/nikicat/secrets-dispatcher/internal/texttmpl"
)

// Returns the operations that the YAML list declares, and panics when the
// list does not load.
func mustOperations(text string) []Operation {
	var ops []Operation
	if err := unmarshalConfig(text, &ops); err != nil {
		panic(err)
	}
	return ops
}

// Decodes the YAML as the config loader does, refusing unknown keys.
func unmarshalConfig(text string, v any) error {
	d := yaml.NewDecoder(strings.NewReader(text))
	d.KnownFields(true)
	return d.Decode(v)
}

// Returns what an HTTP request runs among the operations, as the proxy finds
// it.
func run(t *testing.T, ops []Operation, method, target, contentType, body string) ([]invocation, error) {
	resolved, err := APIConfig{Name: "github", Operations: ops}.resolve()
	require.NoError(t, err)
	return resolved.protocols.invocations(testRequest(t, method, target, contentType, body))
}

// Returns the HTTP request as forward builds it.
func testRequest(t *testing.T, method, target, contentType, body string) httpRequest {
	req, err := http.NewRequest(method, target, strings.NewReader(body))
	require.NoError(t, err)
	req.Header.Set("Content-Type", contentType)
	path, err := parseRequestPath(req.URL)
	require.NoError(t, err)
	r, err := newHTTPRequest(req, path)
	require.NoError(t, err)
	return r
}

// A JSON body is compacted and a form becomes an object; other bodies have no
// JSON.
func TestHTTPRequestJSON(t *testing.T) {
	asJSON := func(contentType, body string) json.RawMessage {
		return testRequest(t, "POST", "https://api.github.com/", contentType, body).json()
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
	assert.Equal(t, OperationName("issues.comment"), ops[0].Name)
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
	assert.Equal(t, OperationName("user.repos"), invs[0].op.Name)
	_, err = run(t, ops, "GET", "https://github.com/user", "", "")
	assert.ErrorAs(t, err, &noOperationError{})
}

// The draft for a request with an escaped slash loads as config and matches
// that request.
func TestDraftMatchesEscapedSlash(t *testing.T) {
	const url = "https://api.github.com/repos/alice/x/git/refs/heads%2Ffix%2Fy"
	_, err := run(t, nil, "DELETE", url, "", "")
	var none noOperationError
	require.ErrorAs(t, err, &none)
	out, err := yaml.Marshal([]Operation{none.draft})
	require.NoError(t, err)
	_, err = run(t, mustOperations(string(out)), "DELETE", url, "", "")
	assert.NoError(t, err)
}

// The config spells each operation back as it read it.
func TestOperationYAMLRoundTrip(t *testing.T) {
	ops := mustOperations(`
- {name: issues.addComment, request: {host: api.github.com, graphql: {mutation: addComment}}, show: [input.body], action: "Comment", target: "issue", description: "{{.input.body}}"}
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
		assert.Equal(t, ops[i].pattern, again[i].pattern)
		assert.Equal(t, ops[i].Action.String(), again[i].Action.String())
		assert.Equal(t, ops[i].Target.String(), again[i].Target.String())
		assert.Equal(t, ops[i].Description.String(), again[i].Description.String())
	}
}

// An operation fails to load as Operation.UnmarshalYAML says.
func TestOperationRejects(t *testing.T) {
	for text, want := range map[string]string{
		`{name: a, request: {method: POST, git: push}}`:                                                                        "a: the request must name one of [git graphql method], and names [git method]",
		`{name: a, request: {host: github.com}}`:                                                                               "a: the request must name one of [git graphql method], and names []",
		`{name: a, request: {other: x}}`:                                                                                       "field other not found",
		`{name: a, request: {graphql: {query: a, mutation: b}}}`:                                                               "one operation type",
		`{name: a, request: {graphql: {}}}`:                                                                                    "one operation type",
		`{name: a, request: {method: GET}}`:                                                                                    "no path",
		`{name: a, request: {method: GET, path: "/x/{body}"}, show: [title]}`:                                                  "a: shown field title: templates read it under path parameter body",
		`{name: a, request: {path: "/{owner}/graphql", graphql: {mutation: x}}, show: [owner]}`:                                "a: shown field owner: templates read it under path parameter owner",
		`{name: a, request: {path: "/{input}/graphql", graphql: {mutation: x}}, show: [input.body]}`:                           "a: shown field input.body: templates read it under path parameter input",
		`{name: a, request: {method: get, path: /}}`:                                                                           "not in upper case",
		`{name: a, request: {method: , path: /}}`:                                                                              "names []",
		`{name: a, request: {git: pull}}`:                                                                                      "unknown git service",
		`{name: a, request: {graphql: {read: a}}}`:                                                                             "unknown GraphQL operation type",
		`{name: a, request: {method: GET, path: /x}, action: "{{.y}}"}`:                                                        `checking "action" at <.y>: can't use field y`,
		`{name: a, request: {method: GET, path: /x}, action: "{{"}`:                                                            "unclosed action",
		`{name: a, request: {method: GET, path: /x}, show: [a], description: "{{with .body.a}}{{.}}{{else}}{{.typo}}{{end}}"}`: "can't use field typo",
		`{name: a, request: {method: GET, path: /x}, show: [title], action: "{{.title}}"}`:                                     "can't use field title",
		`{name: a, request: {method: GET, path: /x}, show: [input.body], action: "{{with .body.input}}{{.typo}}{{end}}"}`:      "can't use field typo",
		`{name: a, request: {method: GET, path: /x}, show: [title], action: "{{with .body.title}}{{.x}}{{end}}"}`:              "can't use field x in type string",
		`{name: a, request: {method: GET, path: /x}, action: "{{define \"t\"}}{{.typo}}{{end}}{{template \"t\" .}}"}`:          "can't use field typo",
		`{name: a, request: {method: GET, path: /x}, action: "{{block \"t\" .}}{{.typo}}{{end}}"}`:                             "can't use field typo",
		`{name: a, request: {method: GET, path: /x}, show: [input.body], action: "{{$x := .body.input}}{{$x.typo}}"}`:          "can't use field typo",
		`{name: a, request: {method: GET, path: /x}, show: [title], action: "{{cut \"x\" .body.title}}"}`:                      "expected int",
		`{name: a, request: {method: GET, path: /x}, action: "{{template \"nope\"}}"}`:                                         "template \"nope\" not defined",
		`{name: a, request: {method: GET, path: /x}, summary: "a"}`:                                                            "field summary not found",
		`{name: a, request: {method: GET, path: /x}, show: [input.body], action: "{{range .body.input}}{{.}}{{end}}"}`:         "range can't iterate",
	} {
		var op Operation
		assert.ErrorContains(t, unmarshalConfig(text, &op), want, text)
	}
}

// The accepted protocol keys are requestWire's.
func TestProtocolKeysAreRequestWireKeys(t *testing.T) {
	assertKeysAreTags[requestWire](t, (requestWire{}).protocolKeys())
}

// Asserts that the keys' names are the yaml tags of W's pointer fields.
func assertKeysAreTags[W, T any](t *testing.T, keys []variantKey[T]) {
	t.Helper()
	var tags, names []string
	for f := range reflect.TypeFor[W]().Fields() {
		if f.Type.Kind() == reflect.Pointer {
			tags = append(tags, strings.Split(f.Tag.Get("yaml"), ",")[0])
		}
	}
	for _, k := range keys {
		names = append(names, k.name)
	}
	assert.ElementsMatch(t, tags, names)
}

// A template may read a declared name inside {{with}} of its parent, through $,
// and through a variable, which a branch may shadow or assign.
func TestOperationAcceptsNestedRead(t *testing.T) {
	var op Operation
	assert.NoError(t, unmarshalConfig(`{name: a, request: {method: GET, path: /x}, show: [input.body], action: "{{with .body.input}}{{.body}}{{$.body.input.body}}{{end}}"}`, &op))
	assert.NoError(t, unmarshalConfig(`{name: a, request: {method: GET, path: /x}, show: [input.body], action: "{{$x := .body.input}}{{$x.body}}"}`, &op))
	for _, action := range []string{
		`{{$y := .body.input}}{{with .body.title}}{{$y := .}}{{.}}{{else}}{{$y.body}}{{end}}`,
		`{{$y := .body.title}}{{with .body.input}}{{$y = .}}{{end}}{{$y.body}}`,
		`{{$y := .body.title}}{{if true}}{{$y = .body.input}}{{end}}{{$y.body}}`,
		`{{template "t" $x := .body.input}}{{$x.body}}{{define "t"}}{{.body}}{{end}}`,
	} {
		assert.NoError(t, unmarshalConfig(`{name: a, request: {method: GET, path: /x}, show: [input.body, title], action: '`+action+`'}`, &op), action)
	}
}

// An operation shows the body fields it names that the body has.
func TestOperationShowsBodyFields(t *testing.T) {
	op := Operation{Show: []approval.FieldPath{"input.body", "missing"}}
	assert.Equal(t, approval.ShownFields{{Path: "input.body", Value: []byte(`"hi"`)}}, op.shown([]byte(`{"input":{"body":"hi"}}`)))
	assert.Empty(t, op.shown(nil))
}

// An approval's text comes from the operation's templates, or from the
// defaults where they make none (ADR 0021).
func TestOperationRender(t *testing.T) {
	ops := mustOperations(`
- name: pulls.update
  request: {method: PATCH, path: "/repos/{owner}/{repo}/pulls/{pull_number}"}
  show: [title, body, input.state]
  action: "Edit PR{{with .body.title}}: {{.}}{{end}}"
  target: "{{.owner}}/{{.repo}}#{{.pull_number}}\n"
  description: "{{with .body.input.state}}State: {{.}}\n{{end}}{{cut 5 .body.body}}"
- name: pulls.get
  request: {method: GET, path: "/repos/{owner}/{repo}/pulls/{pull_number}"}
  show: [title]
  action: "{{with .body.title}}Get {{.}}{{end}}\n"
- name: pulls.delete
  request: {method: DELETE, path: "/repos/{owner}/{repo}/pulls/{pull_number}"}
  show: [title, body, input.state]
`)
	type rendered struct{ action, target, description string }
	for _, tc := range []struct {
		method, body string
		want         rendered
	}{
		{"PATCH", `{"body":"long body","input":{"state":"closed"}}`, rendered{"Edit PR", "alice/app#7", "State: closed\nlong…"}},
		{"GET", "", rendered{"github.pulls.get", "alice/app/7", ""}},
		{"DELETE", `{"title":"a\nb","input":{"state":"closed"}}`, rendered{"github.pulls.delete", "alice/app/7", "title: a b\ninput.state: closed"}},
	} {
		invs, err := run(t, ops, tc.method, "https://api.github.com/repos/alice/app/pulls/7", "application/json", tc.body)
		require.NoError(t, err)
		p := invs[0].payload(httpRequest{}, texttmpl.NoLookups{})
		assert.Equal(t, tc.want, rendered{p.Action.String(), p.Target.String(), p.Description.String()}, tc.method)
	}
}
