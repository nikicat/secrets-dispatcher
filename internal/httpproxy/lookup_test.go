package httpproxy

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gopkg.in/yaml.v3"

	"github.com/nikicat/secrets-dispatcher/internal/approval"
	"github.com/nikicat/secrets-dispatcher/internal/texttmpl"
)

// The test API's lookups and the operations that call them.
const lookupConfig = `
lookups:
  repository:
    params: [id]
    request: {path: /api/graphql, graphql: "query($id: ID!) { node(id: $id) { ... on Repository { nameWithOwner } } }"}
    format: "{{.data.node.nameWithOwner}}"
  release:
    params: [file]
    request: {method: GET, path: "/public/{file}"}
    format: "{{.title}}"
operations:
  - {name: get.node, request: {graphql: {query: node}}}
  - name: pr
    request: {graphql: {mutation: createPullRequest}}
    show: [input.repositoryId]
    target: '{{lookup "repository" .input.repositoryId}}'
  - name: tag
    request: {method: POST, path: /api/tag}
    show: [file]
    target: '{{.body.file | lookup "release"}}'
`

// Returns the test API with the lookups of lookupConfig.
func lookupAPI(t *testing.T) APIConfig {
	var extra struct {
		Lookups    map[LookupName]LookupConfig `yaml:"lookups"`
		Operations []Operation                 `yaml:"operations"`
	}
	require.NoError(t, unmarshalConfig(lookupConfig, &extra))
	api := githubAPI()
	api.Hosts = hosts("127.0.0.1")
	api.Lookups = extra.Lookups
	api.Operations = append(api.Operations, extra.Operations...)
	return api
}

// An upstream that answers a node lookup for R_1 with alice/app, a release
// lookup for v1 with its title, and anything else with an error. It counts
// the lookups and keeps the last one's Authorization and path.
type lookupUpstream struct {
	*httptest.Server
	lookups  atomic.Int32
	auth     atomic.Value
	lastPath atomic.Value
}

func newLookupUpstream(t *testing.T) *lookupUpstream {
	u := &lookupUpstream{}
	u.Server = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/api/graphql" && r.Method == "POST":
			data, _ := io.ReadAll(r.Body)
			body, _ := parseGraphQLBody(data)
			if !strings.Contains(body.query, "node(") {
				io.WriteString(w, `{"data":{}}`)
				return
			}
			u.count(r)
			if body.variables["id"] == "R_1" {
				io.WriteString(w, `{"data":{"node":{"nameWithOwner":"alice/app"}}}`)
				return
			}
			io.WriteString(w, `{"data":{"node":null}}`)
		case strings.HasPrefix(r.URL.Path, "/public/"):
			u.count(r)
			if r.URL.EscapedPath() == "/public/v1" {
				io.WriteString(w, `{"title":"Release one"}`)
				return
			}
			http.NotFound(w, r)
		default:
			io.WriteString(w, "ok")
		}
	}))
	t.Cleanup(u.Close)
	return u
}

func (u *lookupUpstream) count(r *http.Request) {
	u.lookups.Add(1)
	u.auth.Store(r.Header.Get("Authorization"))
	u.lastPath.Store(r.URL.EscapedPath())
}

// The proxy for lookupAPI, with its client, upstream and approval manager.
type lookupProxy struct {
	t        *testing.T
	client   *http.Client
	upstream *lookupUpstream
	mgr      *approval.Manager
}

// Starts the proxy for lookupAPI in front of the upstream, which also answers
// the lookups that go to port 443.
func serveLookups(t *testing.T, u *lookupUpstream, mgr *approval.Manager) lookupProxy {
	client := serveProxy(t, u.Server, lookupAPI(t), mgr, func(px *Proxy) {
		px.transport.DialContext = func(ctx context.Context, network, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, network, u.Listener.Addr().String())
		}
	}).client
	return lookupProxy{t: t, client: client, upstream: u, mgr: mgr}
}

// Sends the request through the proxy as the client, and returns the target
// that its approval showed.
func (p lookupProxy) target(method approval.HTTPMethod, path, contentType, body string) string {
	p.t.Helper()
	req, err := http.NewRequest(string(method), p.upstream.URL+path, strings.NewReader(body))
	require.NoError(p.t, err)
	req.Header.Set("Content-Type", contentType)
	req.Header.Set("Authorization", bearer(string(clientSecret)))
	status, _ := send(p.t, p.client, req)
	require.Equal(p.t, http.StatusOK, status)
	return p.mgr.History()[0].Request.Text.Target.String()
}

// A template's lookup goes upstream with the upstream secret, names the target,
// and is asked once for the same arguments. A lookup that fails shows its
// argument instead.
func TestLookupNamesTheTarget(t *testing.T) {
	u := newLookupUpstream(t)
	mgr := approval.NewManagerForTest(approval.ManagerConfig{Rules: []approval.ConfigRule{
		rule(approval.RuleApprove, "*.pr"),
		rule(approval.RuleApprove, "*.tag"),
	}})
	px := serveLookups(t, u, mgr)
	pr := func(id string) string {
		return px.target("POST", "/api/graphql", "application/json",
			graphQLRequest(t, `mutation { createPullRequest(input: {repositoryId: "`+id+`"}) { clientMutationId } }`))
	}

	assert.Equal(t, "alice/app", pr("R_1"))
	assert.Equal(t, bearer(token), u.auth.Load())
	assert.Equal(t, "alice/app", pr("R_1"))
	assert.Equal(t, int32(1), u.lookups.Load(), "the second request reuses the answer")
	assert.Equal(t, "R_2", pr("R_2"), "a null node fails the format, so the id shows")

	tag := func(file string) string {
		return px.target("POST", "/api/tag", "application/x-www-form-urlencoded", "file="+file)
	}
	assert.Equal(t, "Release one", tag("v1"))
	assert.Equal(t, "a/..", tag("a%2F.."), "a slash stays inside its segment, and the 404 shows the value")
	assert.Equal(t, "/public/a%2F..", u.lastPath.Load())
	before := u.lookups.Load()
	assert.Equal(t, "..", tag(".."))
	assert.Equal(t, before, u.lookups.Load(), "a .. segment never goes upstream")
}

func TestLookupConfigIsChecked(t *testing.T) {
	assert.NoError(t, lookupAPI(t).Validate())
	at := func(name OperationName) int {
		return slices.IndexFunc(lookupAPI(t).Operations, func(o Operation) bool { return o.Name == name })
	}
	for want, edit := range map[string]func(*APIConfig){
		fmt.Sprintf(`operations[%d]: no lookup "repository"`, at("pr")): func(c *APIConfig) { delete(c.Lookups, "repository") },
		fmt.Sprintf(`operations[%d]: lookup "release" takes 1 arguments, and gets 2`, at("tag")): func(c *APIConfig) {
			c.Operations[at("tag")].Target = mustText(t, `{{lookup "release" .body.file .body.file}}`)
		},
		"lookups.release: its format calls lookup": withLookup("release", func(l *LookupConfig) {
			l.Format = mustText(t, `{{lookup "repository" .title}}`)
		}),
		"lookups.release: no format": withLookup("release", func(l *LookupConfig) { l.Format = texttmpl.Template{} }),
		"lookups.release: the request uses tag, which params lacks": withLookup("release", func(l *LookupConfig) {
			l.Request = lookupRequest(t, `{method: GET, path: "/public/{file}", query: [tag]}`)
		}),
		"lookups.release: the request leaves extra unused": withLookup("release", func(l *LookupConfig) {
			l.Params = append(l.Params, "extra")
		}),
		"lookups.repository: a GraphQL lookup's path takes no parameters": withLookup("repository", func(l *LookupConfig) {
			l.Request = lookupRequest(t, `{path: "/api/{id}", graphql: "{ viewer { login } }"}`)
		}),
		"lookups.repository: the request uses id, which params lacks": withLookup("repository", func(l *LookupConfig) {
			l.Params = []approval.ParamName{"node"}
		}),
		"lookups.repository: the request leaves extra unused": withLookup("repository", func(l *LookupConfig) {
			l.Params = append(l.Params, "extra")
		}),
		"lookups.release: no operation matches GET": withLookup("release", func(l *LookupConfig) {
			l.Request = lookupRequest(t, `{method: GET, path: "/api/{file}"}`)
		}),
		"lookups.release: no route matches": withLookup("release", func(l *LookupConfig) {
			l.Request = lookupRequest(t, `{method: GET, path: "/other/{file}"}`)
		}),
	} {
		c := lookupAPI(t)
		edit(&c)
		assert.ErrorContains(t, c.Validate(), want)
	}
	for request, want := range map[string]string{
		`{query: [file], path: /x}`: "the request must name one of [graphql method], and names []",
		`{method: GET}`:             "the request needs a path",
		`{graphql: }`:               "the request must name one of [graphql method], and names []",
		`{method: POST, graphql: "{ viewer { login } }"}`: "the request must name one of [graphql method], and names [graphql method]",
		`{query: [id], graphql: "{ viewer { login } }"}`:  "a GraphQL request takes no query",
	} {
		var r LookupRequest
		assert.ErrorContains(t, unmarshalConfig(request, &r), want)
	}
	for want, document := range map[string]string{
		"a lookup only reads, and the document is a mutation": "mutation { closeIssue(input: {}) { clientMutationId } }",
		"the document holds 2 operations, not one":            "query a { viewer { login } } query b { viewer { id } }",
		"Expected Name": "query {",
	} {
		var r LookupRequest
		assert.ErrorContains(t, unmarshalConfig(fmt.Sprintf("{graphql: %q}", document), &r), want)
	}
}

// The accepted variant keys are lookupRequestWire's.
func TestVariantKeysAreLookupRequestWireKeys(t *testing.T) {
	assertKeysAreTags[lookupRequestWire](t, (lookupRequestWire{}).variantKeys())
}

func TestLookupRequestRoundTrips(t *testing.T) {
	for _, text := range []string{
		`{host: 127.0.0.1, path: /api/graphql, graphql: "query($id: ID!) { node(id: $id) { id } }"}`,
		`{host: 127.0.0.1, method: GET, path: "/public/{file}", query: [tag]}`,
	} {
		r := lookupRequest(t, text)
		out, err := yaml.Marshal(r)
		require.NoError(t, err)
		assert.Equal(t, r, lookupRequest(t, string(out)), text)
	}
}

// Returns the lookup request that the YAML spells.
func lookupRequest(t *testing.T, text string) LookupRequest {
	var r LookupRequest
	require.NoError(t, unmarshalConfig(text, &r))
	return r
}

// Returns an edit of an API that applies edit to its named lookup.
func withLookup(name LookupName, edit func(*LookupConfig)) func(*APIConfig) {
	return func(c *APIConfig) {
		l := c.Lookups[name]
		edit(&l)
		c.Lookups[name] = l
	}
}

func mustText(t *testing.T, text string) texttmpl.Template {
	var tt texttmpl.Template
	require.NoError(t, tt.UnmarshalText([]byte(text)))
	return tt
}
