package httpproxy

import (
	"net/url"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/nikicat/secrets-dispatcher/internal/approval"
)

// A path template matches a path with the same literal segments, and gives
// each {name} segment as a parameter in the template's order.
func TestPathTemplateMatches(t *testing.T) {
	tmpl := pathTemplate("/repos/{owner}/{repo}/issues")
	params, ok := tmpl.match(mustPath("/repos/alice/x/issues"))
	require.True(t, ok)
	assert.Equal(t, approval.Params{{Name: "owner", Values: []string{"alice"}}, {Name: "repo", Values: []string{"x"}}}, params)

	for _, path := range []string{"/repos/alice/x", "/repos/alice/x/issues/1", "/repos/alice/x/pulls", "/repos//x/issues"} {
		_, ok := tmpl.match(mustPath(path))
		assert.False(t, ok, path)
	}
	_, ok = pathTemplate("/").match(mustPath("/"))
	assert.True(t, ok)
}

// A request's path must start with a slash.
func TestParseRequestPathRejectsRelative(t *testing.T) {
	_, err := parseRequestPath(&url.URL{Path: "repos/alice"})
	assert.ErrorContains(t, err, "does not start with /")
}

// Returns the request path of the escaped path, and panics when it does not
// parse.
func mustPath(escaped string) requestPath {
	u, err := url.Parse(escaped)
	if err != nil {
		panic(err)
	}
	p, err := parseRequestPath(u)
	if err != nil {
		panic(err)
	}
	return p
}

// Pins ADR 0019's path parameter. An escaped slash stays inside it, and a
// plain slash still splits segments.
func TestPathTemplateMatchesEscapedSlash(t *testing.T) {
	tmpl := pathTemplate("/repos/{owner}/{repo}/git/refs/{ref}")
	params, ok := tmpl.match(mustPath("/repos/alice/x/git/refs/heads%2Ffix%2Fy"))
	require.True(t, ok)
	assert.Equal(t, approval.Params{{Name: "owner", Values: []string{"alice"}}, {Name: "repo", Values: []string{"x"}}, {Name: "ref", Values: []string{"heads/fix/y"}}}, params)

	_, ok = tmpl.match(mustPath("/repos/alice/x/git/refs/heads/fix"))
	assert.False(t, ok)
}

// Pins ADR 0019's {name*} parameter.
func TestPathTemplateMatchesRest(t *testing.T) {
	tmpl := pathTemplate("/repos/{owner}/{repo}/contents/{path*}")
	for path, want := range map[string]string{
		"/repos/alice/x/contents/README.md":        "README.md",
		"/repos/alice/x/contents/app/package.json": "app/package.json",
		"/repos/alice/x/contents/a%2Fb/c":          "a/b/c",
	} {
		params, ok := tmpl.match(mustPath(path))
		require.True(t, ok, path)
		assert.Equal(t, approval.Param{Name: "path", Values: []string{want}}, params[2], path)
	}
	for _, path := range []string{"/repos/alice/x/contents", "/repos/alice/x/contents/", "/repos/alice/x/contents/a//b", "/repos/alice/x/contents/a/"} {
		_, ok := tmpl.match(mustPath(path))
		assert.False(t, ok, path)
	}
}

// A raw brace beside an escaped slash keeps the slash inside its segment.
func TestRequestPathKeepsRawPath(t *testing.T) {
	assert.Equal(t, requestPath{"x", "{n}", "heads/fix"}, mustPath("/x/{n}/heads%2Ffix"))
}

// A filled {name} value with a slash stays one segment, a {name*} value splits
// at its slashes, and an empty, . or .. segment is refused.
func TestPathTemplateFills(t *testing.T) {
	tmpl := pathTemplate("/repos/{owner}/{ref}/{path*}")
	p, err := tmpl.fill(map[approval.ParamName]string{"owner": "alice", "ref": "heads/fix", "path": "app/package.json"})
	require.NoError(t, err)
	assert.Equal(t, requestPath{"repos", "alice", "heads/fix", "app", "package.json"}, p)
	assert.Equal(t, "/repos/alice/heads%2Ffix/app/package.json", p.url().RawPath)

	for _, v := range []string{"", ".", ".."} {
		_, err := tmpl.fill(map[approval.ParamName]string{"owner": v, "ref": "x", "path": "x"})
		assert.ErrorContains(t, err, "cannot be a path segment", v)
	}
	for _, v := range []string{"", ".", "..", "a/", "a//b", "a/../b", "./a"} {
		_, err := tmpl.fill(map[approval.ParamName]string{"owner": "alice", "ref": "x", "path": v})
		assert.ErrorContains(t, err, "cannot be a path segment", v)
	}
}

// Filling the parameters that a path matched gives the path back (ADR 0019).
func TestPathTemplateFillInvertsMatch(t *testing.T) {
	tmpl := pathTemplate("/repos/{owner}/{ref}/contents/{path*}")
	for _, path := range []string{"/repos/alice/heads%2Ffix/contents/README.md", "/repos/alice/x/contents/app/src/main.go"} {
		params, ok := tmpl.match(mustPath(path))
		require.True(t, ok, path)
		values := map[approval.ParamName]string{}
		for _, param := range params {
			values[param.Name] = param.Values[0]
		}
		p, err := tmpl.fill(values)
		require.NoError(t, err, path)
		assert.Equal(t, mustPath(path), p, path)
	}
}

// A path template fails to load for each error that PathTemplate.UnmarshalText names.
func TestPathTemplateRejects(t *testing.T) {
	for text, want := range map[string]string{
		"repos/{owner}":           "does not start with /",
		"/repos/x{owner}":         "must be a whole {name}",
		"/repos/{owner}/{owner}":  "appears twice",
		"/repos/{owner}/{owner*}": "appears twice",
		"/repos/{path*}/x":        "must be the last segment",
		"/repos/{1owner}":         "invalid parameter name",
		"/repos/bad%zz":           "invalid URL escape",
	} {
		var tmpl PathTemplate
		assert.ErrorContains(t, tmpl.UnmarshalText([]byte(text)), want, text)
	}
}

func pathTemplate(s string) PathTemplate {
	var t PathTemplate
	if err := t.UnmarshalText([]byte(s)); err != nil {
		panic(err)
	}
	return t
}
