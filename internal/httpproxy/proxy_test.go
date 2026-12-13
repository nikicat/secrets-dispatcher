package httpproxy

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"io"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gopkg.in/yaml.v3"

	"github.com/nikicat/secrets-dispatcher/internal/approval"
	"github.com/nikicat/secrets-dispatcher/internal/testutil"
)

const (
	remoteName   approval.RemoteName = "laptop"
	clientSecret ClientSecret        = "sdp_alice"
	token                            = "ghp_real"
)

var remote = remoteName.Client()

// The routes of the API that the tests proxy.
var testRoutes = []Route{
	{Path: approval.MustGlob("/repo.git/**"), Auth: Basic},
	{Path: approval.MustGlob("/public/**"), Auth: NoAuth},
	{Path: approval.MustGlob("/api/**"), Auth: Bearer},
}

// The operations of the API that the tests proxy. Those that only read are
// named get.*.
const testOperations = `
- {name: get.search, request: {method: GET, path: /api/search}}
- {name: get.user, request: {method: GET, path: /api/user}}
- {name: get.refs, request: {method: GET, path: /repo.git/info/refs}}
- {name: get.release, request: {method: GET, path: "/public/{file}"}}
- {name: mint, request: {method: POST, path: /api/mint}}
- {name: chat.post, request: {method: POST, path: /api/chat.postMessage}, show: [text]}
- {name: get.viewer, request: {graphql: {query: viewer}}}
- {name: comment, request: {graphql: {mutation: addComment}}, show: [input.body]}
`

// Returns a valid API config, which a test may change.
func githubAPI() APIConfig {
	return APIConfig{Name: "github", Hosts: hosts("github.com"), Routes: testRoutes, Operations: mustOperations(testOperations)}
}

// What the upstream server saw of each request.
type seen struct {
	auth, path, query string
}

// Starts an upstream TLS server that records each request and answers "ok".
func upstream(t *testing.T) (*httptest.Server, chan seen) {
	got := make(chan seen, 10)
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got <- seen{r.Header.Get("Authorization"), r.URL.Path, r.URL.RawQuery}
		io.WriteString(w, "ok")
	}))
	t.Cleanup(srv.Close)
	return srv, got
}

// Starts the proxy as serveProxy does, for the test API on the given host.
func proxied(t *testing.T, srv *httptest.Server, host string, mgr *approval.Manager) *http.Client {
	api := githubAPI()
	api.Hosts = hosts(host)
	return serveProxy(t, srv, api, mgr, nil).client
}

// A proxy that a test serves.
type testProxy struct {
	url *url.URL
	// Sends through the proxy, and trusts the API's CA and the upstream's
	// certificate.
	client *http.Client
}

// Starts the proxy for the API in front of srv. A non-nil setup changes the
// proxy before it serves.
func serveProxy(t *testing.T, srv *httptest.Server, api APIConfig, mgr *approval.Manager, setup func(*Proxy)) testProxy {
	upstreamRoots := x509.NewCertPool()
	upstreamRoots.AddCert(srv.Certificate())
	backend := &fakeBackend{items: map[string][]byte{
		api.secretAttributes().String():                                           []byte(token),
		clientSecretItem(RemoteChannel(remoteName), api.Name).Attributes.String(): []byte(clientSecret),
	}}
	px, err := New(t.Context(), Config{
		Backend: backend,
		Manager: mgr,
		APIs:    []APIConfig{api},
		RootCAs: upstreamRoots,
	})
	require.NoError(t, err)
	if setup != nil {
		setup(px)
	}
	h, err := px.Handler(t.Context(), RemoteChannel(remoteName))
	require.NoError(t, err)
	p := httptest.NewServer(h)
	t.Cleanup(p.Close)

	clientRoots := upstreamRoots.Clone()
	clientRoots.AddCert(px.apis[0].CA.Leaf)
	proxyURL, err := url.Parse(p.URL)
	require.NoError(t, err)
	return testProxy{url: proxyURL, client: &http.Client{Transport: &http.Transport{
		Proxy:           http.ProxyURL(proxyURL),
		TLSClientConfig: &tls.Config{RootCAs: clientRoots},
	}, Timeout: 10 * time.Second}}
}

// Waits for one request to be pending and returns it. Fails the test without
// stopping it, so a goroutine may call it.
func waitPending(t *testing.T, mgr *approval.Manager) (approval.Pending, bool) {
	if !assert.Eventually(t, func() bool { return len(mgr.Pending()) == 1 }, 5*time.Second, 10*time.Millisecond) {
		return approval.Pending{}, false
	}
	return mgr.Pending()[0], true
}

// Decides the next request that waits for the user with the given decision.
// Returns at once, so call it before the request is sent.
func answerNext(t *testing.T, mgr *approval.Manager, d approval.Decision) {
	go func() {
		if p, ok := waitPending(t, mgr); ok {
			assert.NoError(t, mgr.Decide(p.ID, d))
		}
	}()
}

func send(t *testing.T, c *http.Client, req *http.Request) (int, string) {
	t.Helper()
	resp, err := c.Do(req)
	require.NoError(t, err)
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(body)
}

// Returns the rule that decides the operations of the API that the glob
// matches, for the remote client.
func rule(action approval.RuleAction, operation string) approval.ConfigRule {
	return approval.ConfigRule{Action: action, Client: approval.MustGlob(string(remote)), Operation: approval.Globs{approval.MustGlob(operation)}}.Resolve()
}

// Returns a manager whose one rule approves every operation that only reads.
func approvingReads() *approval.Manager {
	return approval.NewManagerForTest(approval.ManagerConfig{Rules: []approval.ConfigRule{
		rule(approval.RuleApprove, "*.get.*"),
	}})
}

func newRequest(t *testing.T, method, target string) *http.Request {
	req, err := http.NewRequest(method, target, nil)
	require.NoError(t, err)
	return req
}

// A request that authenticates with the client secret and that a rule
// approves goes upstream with the upstream secret in its place, in the route's
// scheme. A Basic request keeps its user name.
func TestApprovedRequestGoesUpstreamWithTheSecret(t *testing.T) {
	srv, got := upstream(t)
	c := proxied(t, srv, "127.0.0.1", approvingReads())

	req := newRequest(t, "GET", srv.URL+"/api/search?q="+string(clientSecret))
	req.Header.Set("Authorization", bearer(string(clientSecret)))
	status, _ := send(t, c, req)
	require.Equal(t, http.StatusOK, status)
	assert.Equal(t, seen{bearer(token), "/api/search", "q=" + string(clientSecret)}, <-got)

	req = newRequest(t, "GET", srv.URL+"/repo.git/info/refs")
	req.SetBasicAuth("x-access-token", string(clientSecret))
	status, _ = send(t, c, req)
	require.Equal(t, http.StatusOK, status)
	assert.Equal(t, basic("x-access-token", token), (<-got).auth)
}

// A request whose client secret is missing, wrong or in another scheme than
// its route's gets 401 with the route's challenge, and is never asked about.
func TestWrongClientSecretIsUnauthorized(t *testing.T) {
	srv, got := upstream(t)
	mgr := approvingReads()
	c := proxied(t, srv, "127.0.0.1", mgr)

	for _, auth := range []string{"", bearer("sdp_bob"), tokenHeader(string(clientSecret)), basic("alice", string(clientSecret))} {
		req := newRequest(t, "GET", srv.URL+"/api/user")
		if auth != "" {
			req.Header.Set("Authorization", auth)
		}
		resp, err := c.Do(req)
		require.NoError(t, err)
		resp.Body.Close()
		assert.Equal(t, http.StatusUnauthorized, resp.StatusCode, auth)
		assert.Equal(t, `Bearer realm="secrets-dispatcher"`, resp.Header.Get("WWW-Authenticate"), auth)
	}
	assert.Empty(t, got)
	assert.Empty(t, mgr.History())
}

// A request on a route without auth is asked about, and goes upstream as it
// came.
func TestNoAuthRouteGoesAsItCame(t *testing.T) {
	srv, got := upstream(t)
	mgr := approvingReads()
	c := proxied(t, srv, "127.0.0.1", mgr)

	req := newRequest(t, "GET", srv.URL+"/public/release.tar.gz")
	req.Header.Set("Authorization", bearer("anything"))
	status, _ := send(t, c, req)
	require.Equal(t, http.StatusOK, status)
	assert.Equal(t, bearer("anything"), (<-got).auth)
	assert.Len(t, mgr.History(), 1)
}

// A GraphQL request asks once per root field, each as its operation with the
// fields that it shows. One whose root field is no operation, or whose body
// does not decode, is refused unasked.
func TestGraphQLAsksPerRootField(t *testing.T) {
	srv, got := upstream(t)
	mgr := approval.NewManagerForTest(approval.ManagerConfig{Rules: []approval.ConfigRule{
		rule(approval.RuleApprove, "*.comment"),
		rule(approval.RuleApprove, "*.get.*"),
	}})
	c := proxied(t, srv, "127.0.0.1", mgr)
	post := func(query string) (int, string) {
		req, err := http.NewRequest("POST", srv.URL+"/api/graphql", strings.NewReader(graphQLRequest(t, query)))
		require.NoError(t, err)
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Authorization", bearer(string(clientSecret)))
		return send(t, c, req)
	}

	status, _ := post(`mutation { addComment(input: {body: "hi"}) { id } }`)
	require.Equal(t, http.StatusOK, status)
	<-got
	status, _ = post(`{ viewer { login } me: viewer { id } }`)
	require.Equal(t, http.StatusOK, status)
	<-got
	status, body := post(`mutation { addComment(input: {body: "hi"}) { id } deleteRepository(id: 1) }`)
	assert.Equal(t, http.StatusForbidden, status)
	assert.Contains(t, body, "github: no operation matches GraphQL mutation deleteRepository")
	status, _ = post(`mutation {`)
	assert.Equal(t, http.StatusBadRequest, status)
	assert.Empty(t, got)

	history := mgr.History()
	require.Len(t, history, 4, "one request asks once per root field, and the refused one is recorded")
	refused := history[0].Request.Payload.(approval.HTTPRequestPayload)
	op := loadDraft(t, refused.Draft)
	assert.Equal(t, graphQLPattern{graphQLMutation, approval.MustGlob("deleteRepository")}, op.pattern)
	payload := history[3].Request.Payload.(approval.HTTPRequestPayload) // the oldest
	assert.Equal(t, approval.OperationName("github.comment"), payload.Op)
	assert.Equal(t, approval.ShownFields{{Path: "input.body", Value: []byte(`"hi"`)}}, payload.Shown)
}

// Each request leaves one audit record with its status and result, and the
// record leaves out the URL's query.
func TestRequestsAreRecorded(t *testing.T) {
	logs := testutil.CaptureLogs(t, slog.LevelInfo)
	srv, _ := upstream(t)
	mgr := approvingReads()
	c := proxied(t, srv, "127.0.0.1", mgr)

	req := newRequest(t, "GET", srv.URL+"/api/search?q=secret")
	req.Header.Set("Authorization", bearer(string(clientSecret)))
	status, _ := send(t, c, req)
	require.Equal(t, http.StatusOK, status)
	status, _ = send(t, c, newRequest(t, "GET", srv.URL+"/other"))
	require.Equal(t, http.StatusForbidden, status)

	records := logs.Records("http_request", nil)
	require.Len(t, records, 2)
	assert.Equal(t, "https://"+srv.Listener.Addr().String()+"/api/search", records[0]["url"])
	assert.Equal(t, "ok", records[0]["result"])
	assert.Equal(t, float64(http.StatusOK), records[0]["status"])
	// The record names the approval request that the HTTP request made.
	assert.Equal(t, []any{string(mgr.History()[0].Request.ID)}, records[0]["request_ids"])
	assert.Equal(t, "denied", records[1]["result"])
	assert.Equal(t, float64(http.StatusForbidden), records[1]["status"])
	assert.Contains(t, records[1], "reason")
}

// A request to an API's host that no route matches is refused.
func TestUnroutedRequestIsRefused(t *testing.T) {
	srv, got := upstream(t)
	c := proxied(t, srv, "127.0.0.1", approvingReads())

	status, body := send(t, c, newRequest(t, "GET", srv.URL+"/other"))
	assert.Equal(t, http.StatusForbidden, status)
	assert.Contains(t, body, "no route of github")
	assert.Empty(t, got)
}

// Loads the draft as the config does, and checks that its operation is valid
// for the API that the tests proxy and that its rule approves github.TODO.
// Returns the operation.
func loadDraft(t *testing.T, d *approval.HTTPDraft) Operation {
	t.Helper()
	require.NotNil(t, d)
	var ops []Operation
	require.NoError(t, unmarshalConfig(string(d.Operation), &ops))
	require.Len(t, ops, 1)
	require.NoError(t, ops[0].validate(hosts("127.0.0.1")))
	var rules []approval.ConfigRule
	require.NoError(t, unmarshalConfig(string(d.Rule), &rules))
	require.Len(t, rules, 1)
	assert.Equal(t, approval.Globs{approval.MustGlob("github.TODO")}, rules[0].Operation)
	return ops[0]
}

// An authenticated request that is no operation of the API is refused, and
// nobody is asked (ADR 0019). Its draft loads as config.
func TestUnknownOperationIsRefused(t *testing.T) {
	srv, got := upstream(t)
	mgr := approvingReads()
	c := proxied(t, srv, "127.0.0.1", mgr)

	req := newRequest(t, "GET", srv.URL+"/api/unknown")
	req.Header.Set("Authorization", bearer(string(clientSecret)))
	status, body := send(t, c, req)
	assert.Equal(t, http.StatusForbidden, status)
	assert.Contains(t, body, "github: no operation matches")
	assert.Empty(t, got)
	history := mgr.History()
	require.Len(t, history, 1)
	assert.Equal(t, approval.ResolutionRefused, history[0].Decision.Resolution())
	payload := history[0].Request.Payload.(approval.HTTPRequestPayload)
	assert.Equal(t, &approval.HTTPDraft{
		API:       "github",
		Operation: "- name: TODO\n  request:\n    host: 127.0.0.1\n    path: /api/unknown\n    method: GET\n",
		Rule:      "- action: approve\n  client: remote:laptop\n  operation:\n    - github.TODO\n",
	}, payload.Draft)
	op := loadDraft(t, payload.Draft)
	assert.Equal(t, plainPattern{"GET"}, op.pattern)

	req = newRequest(t, "POST", srv.URL+"/repo.git/git-upload-pack")
	req.SetBasicAuth("x-access-token", string(clientSecret))
	status, _ = send(t, c, req)
	assert.Equal(t, http.StatusForbidden, status)
	history = mgr.History()
	require.Len(t, history, 2)
	op = loadDraft(t, history[0].Request.Payload.(approval.HTTPRequestPayload).Draft)
	assert.Equal(t, gitFetchService, op.pattern)
}

// Parses the client's Authorization value only in the route's scheme, and
// puts another credential in its place in the same scheme.
func TestAuthorization(t *testing.T) {
	for value, want := range map[string]authorization{
		"Bearer x":   {scheme: Bearer, credential: "x"},
		"bearer x":   {scheme: Bearer, credential: "x"},
		"Bearer x y": {scheme: Bearer, credential: "x y"},
	} {
		got, ok := Bearer.parse(value)
		assert.True(t, ok, value)
		assert.Equal(t, want, got, value)
	}
	for _, value := range []string{"", "token x", basic("alice", "x"), "Digest username=x"} {
		_, ok := Bearer.parse(value)
		assert.False(t, ok, value)
	}
	got, ok := Basic.parse(basic("alice", "x:y"))
	require.True(t, ok)
	assert.Equal(t, authorization{scheme: Basic, user: "alice", credential: "x:y"}, got)
	_, ok = Basic.parse("Basic !!")
	assert.False(t, ok)

	assert.Equal(t, basic("alice", "ghp"), got.with("ghp"))
	assert.Equal(t, "token ghp", authorization{scheme: Token, credential: "x"}.with("ghp"))
}

// The first route that matches decides, and a route without a host matches
// every host of the API.
func TestFirstMatchingRouteDecides(t *testing.T) {
	api := APIConfig{Hosts: hosts("github.com", "api.github.com"), Routes: []Route{
		{Host: HostPattern{approval.NewHTTPHost("api.github.com")}, Auth: Token},
		{Path: approval.MustGlob("/*/*/git-*"), Auth: Basic},
		{Host: HostPattern{approval.NewHTTPHost("github.com")}, Auth: NoAuth},
	}}
	for _, tc := range []struct {
		host, path string
		want       AuthScheme
	}{
		{"api.github.com", "/alice/x/git-upload-pack", Token},
		{"github.com", "/alice/x/git-upload-pack", Basic},
		{"github.com", "/alice/x", NoAuth},
	} {
		r, ok := api.route(approval.NewHTTPHost(tc.host), mustPath(tc.path))
		require.True(t, ok)
		assert.Equal(t, tc.want, r.Auth, tc.host+tc.path)
	}
	api.Routes = api.Routes[:1]
	_, ok := api.route(approval.NewHTTPHost("github.com"), mustPath("/"))
	assert.False(t, ok)
}

// A route's glob and an operation's template both keep an escaped slash inside
// its segment. A POST to /alice/x%2Fgraphql is not a GraphQL request.
func TestRouteAndOperationSplitEscapedSlashAlike(t *testing.T) {
	api := APIConfig{Hosts: hosts("github.com"), Routes: []Route{
		{Path: approval.MustGlob("/*/*/info/refs"), Auth: Basic},
		{Auth: NoAuth},
	}}
	path := mustPath("/alice/a%2Fb/info/refs")
	r, ok := api.route(approval.NewHTTPHost("github.com"), path)
	require.True(t, ok)
	assert.Equal(t, Basic, r.Auth)

	params, ok := pathTemplate("/{owner}/{repo}/info/refs").match(path)
	require.True(t, ok)
	assert.Equal(t, approval.Params{{Name: "owner", Values: []string{"alice"}}, {Name: "repo", Values: []string{"a/b"}}}, params)

	post := httpRequest{method: http.MethodPost, path: mustPath("/alice/x%2Fgraphql")}
	assert.False(t, post.postsTo(graphQLPath))
}

// Returns a Bearer Authorization header value.
func bearer(credential string) string {
	return "Bearer " + credential
}

// Returns the Authorization header value that gh sends.
func tokenHeader(credential string) string {
	return "token " + credential
}

// Returns a Basic Authorization header value.
func basic(user, password string) string {
	return "Basic " + base64.StdEncoding.EncodeToString([]byte(user+":"+password))
}

// A request that a deny rule matches never reaches the host.
func TestDenyRuleRefuses(t *testing.T) {
	srv, got := upstream(t)
	mgr := approval.NewManagerForTest(approval.ManagerConfig{Rules: []approval.ConfigRule{
		rule(approval.RuleDeny, "*.mint"),
	}})
	c := proxied(t, srv, "127.0.0.1", mgr)

	req := newRequest(t, "POST", srv.URL+"/api/mint")
	req.Header.Set("Authorization", bearer(string(clientSecret)))
	status, body := send(t, c, req)
	assert.Equal(t, http.StatusForbidden, status)
	assert.Contains(t, body, "secrets-dispatcher")
	assert.Empty(t, got)
}

// A request that no rule decides waits for the user, who sees its operation
// and the body fields that it shows, and goes through once approved.
func TestRequestWaitsForUser(t *testing.T) {
	srv, got := upstream(t)
	mgr := approval.NewManagerForTest(approval.ManagerConfig{Timeout: 10 * time.Second})
	c := proxied(t, srv, "127.0.0.1", mgr)

	go func() {
		p, ok := waitPending(t, mgr)
		if !ok {
			return
		}
		payload := p.Payload.(approval.HTTPRequestPayload)
		assert.Equal(t, approval.OperationName("github.chat.post"), payload.Op)
		assert.Equal(t, approval.ShownFields{{Path: "text", Value: []byte(`"hi"`)}}, payload.Shown)
		assert.Equal(t, remote, p.SenderInfo.Client)
		assert.NoError(t, mgr.Decide(p.ID, approval.Approval(approval.SurfaceCLI)))
	}()
	req, err := http.NewRequest("POST", srv.URL+"/api/chat.postMessage", strings.NewReader("channel=C1&text=hi"))
	require.NoError(t, err)
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Authorization", bearer(string(clientSecret)))
	status, _ := send(t, c, req)
	require.Equal(t, http.StatusOK, status)
	assert.Equal(t, bearer(token), (<-got).auth)
}

// A host that no API lists gets a plain tunnel: the client sees the host's own
// certificate, nothing asks, and the request goes as it came.
func TestUnlistedHostIsTunnelled(t *testing.T) {
	srv, got := upstream(t)
	mgr := approval.NewManagerForTest(approval.ManagerConfig{})
	c := proxied(t, srv, "example.com", mgr)

	req := newRequest(t, "GET", srv.URL+"/")
	req.Header.Set("Authorization", bearer(string(clientSecret)))
	status, _ := send(t, c, req)
	require.Equal(t, http.StatusOK, status)
	assert.Equal(t, bearer(string(clientSecret)), (<-got).auth)
	assert.Empty(t, mgr.History())
}

// An API's host takes requests only over HTTPS.
func TestAPIHostRefusesPlainHTTP(t *testing.T) {
	hits := 0
	srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { hits++ }))
	t.Cleanup(srv.Close)
	tlsSrv, _ := upstream(t)
	c := proxied(t, tlsSrv, "127.0.0.1", approval.NewManagerForTest(approval.ManagerConfig{}))

	status, _ := send(t, c, newRequest(t, "GET", srv.URL+"/"))
	assert.Equal(t, http.StatusForbidden, status)
	assert.Zero(t, hits)
}

func TestTwoAPIsOnOneHost(t *testing.T) {
	mirror := githubAPI()
	mirror.Name = "github-mirror"
	at, err := APIConfigs{githubAPI(), mirror}.Validate()
	assert.EqualError(t, err, "host github.com belongs to github already")
	assert.Equal(t, 1, at)
}

// Returns the API's CA, made for the hosts.
func caFor(t *testing.T, api approval.HTTPAPIName, names ...string) tls.Certificate {
	caPEM, err := NewCA(api, hosts(names...))
	require.NoError(t, err)
	ca, err := caPEM.Certificate()
	require.NoError(t, err)
	return ca
}

// Signs a certificate for the host, a DNS name or an IP address, with the CA,
// and errors when it fails to verify against the CA.
func signFor(t *testing.T, ca tls.Certificate, host string) error {
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: time.Now(), NotAfter: time.Now().Add(time.Hour)}
	if ip := net.ParseIP(host); ip != nil {
		tmpl.IPAddresses = []net.IP{ip}
	} else {
		tmpl.DNSNames = []string{host}
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca.Leaf, &key.PublicKey, ca.PrivateKey)
	require.NoError(t, err)
	leaf, err := x509.ParseCertificate(der)
	require.NoError(t, err)
	roots := x509.NewCertPool()
	roots.AddCert(ca.Leaf)
	_, err = leaf.Verify(x509.VerifyOptions{Roots: roots})
	return err
}

// The CA signs for the API's hosts and their subdomains, and a certificate it
// signs for any other name or address fails to verify.
func TestCASignsOnlyForItsHosts(t *testing.T) {
	ca := caFor(t, "github", "api.github.com", "127.0.0.1")
	assert.NoError(t, signFor(t, ca, "api.github.com"))
	assert.NoError(t, signFor(t, ca, "127.0.0.1"))
	assert.NoError(t, signFor(t, ca, "x.api.github.com"), "a DNS constraint permits subdomains")
	assert.Error(t, signFor(t, ca, "github.com"))
	assert.Error(t, signFor(t, ca, "evil.example"))
	assert.Error(t, signFor(t, ca, "10.0.0.1"))
}

// A CA with hosts of only one name type signs for no name of the other.
func TestCAWithOneNameTypeSignsNoOther(t *testing.T) {
	dnsCA := caFor(t, "github", "api.github.com")
	assert.Error(t, signFor(t, dnsCA, "10.0.0.1"))
	assert.Error(t, signFor(t, dnsCA, "::1"))

	ipCA := caFor(t, "local", "127.0.0.1")
	assert.Error(t, signFor(t, ipCA, "evil.example"))
}

// A remote fetches the certificate of each API's CA from the proxy itself.
func TestProxyServesEachAPICA(t *testing.T) {
	px, err := New(t.Context(), Config{Backend: &fakeBackend{items: map[string][]byte{}}, APIs: []APIConfig{githubAPI()}})
	require.NoError(t, err)
	h, err := px.Handler(t.Context(), RemoteChannel(remoteName))
	require.NoError(t, err)
	p := httptest.NewServer(h)
	t.Cleanup(p.Close)

	status, body := send(t, p.Client(), newRequest(t, "GET", p.URL+caPath("github")))
	require.Equal(t, http.StatusOK, status)
	block, _ := pem.Decode([]byte(body))
	require.NotNil(t, block)
	assert.Equal(t, px.apis[0].CA.Leaf.Raw, block.Bytes)
	status, _ = send(t, p.Client(), newRequest(t, "GET", p.URL+caPath("slack")))
	assert.Equal(t, http.StatusNotFound, status)
}

// A local profile's launcher fetches every API's CA at once.
func TestProxyServesTheCABundle(t *testing.T) {
	slack := APIConfig{Name: "slack", Hosts: []approval.HTTPHost{approval.NewHTTPHost("slack.com")}}
	px, err := New(t.Context(), Config{Backend: &fakeBackend{items: map[string][]byte{}}, APIs: []APIConfig{githubAPI(), slack}})
	require.NoError(t, err)
	h, err := px.Handler(t.Context(), ProfileChannel("work"))
	require.NoError(t, err)
	p := httptest.NewServer(h)
	t.Cleanup(p.Close)

	rest, err := FetchCAs(t.Context(), p.URL)
	require.NoError(t, err)
	for _, a := range px.apis {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		require.NotNil(t, block)
		assert.Equal(t, a.CA.Leaf.Raw, block.Bytes)
	}
	assert.Empty(t, rest)
}

// A launcher that asks before the credentials load gets the proxy's refusal.
func TestFetchCAsErrorsUntilTheProxyLoads(t *testing.T) {
	p := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, unloaded.text(), unloaded.status)
	}))
	t.Cleanup(p.Close)
	_, err := FetchCAs(t.Context(), p.URL)
	assert.ErrorContains(t, err, "503")
}

func TestAPIConfigValidate(t *testing.T) {
	assert.NoError(t, githubAPI().Validate())
	for want, edit := range map[string]func(*APIConfig){
		"no name":                       func(c *APIConfig) { c.Name = "" },
		"github: no hosts":              func(c *APIConfig) { c.Hosts = nil },
		"github: no hosts, or an empty": func(c *APIConfig) { c.Hosts = hosts("") },
		"github: no routes":             func(c *APIConfig) { c.Routes = nil },
		"github: routes[0]: no auth":    func(c *APIConfig) { c.Routes = []Route{{}} },
		"github: routes[0]: host api.github.com is not one of the API's hosts": func(c *APIConfig) {
			c.Routes = []Route{{Host: HostPattern{approval.NewHTTPHost("api.github.com")}, Auth: Token}}
		},
	} {
		c := githubAPI()
		edit(&c)
		assert.ErrorContains(t, c.Validate(), want)
	}
}

// Each field's type rejects a malformed value when it is decoded.
func TestAPIFieldsUnmarshal(t *testing.T) {
	var name approval.HTTPAPIName
	require.NoError(t, name.UnmarshalText([]byte("github")))
	assert.Equal(t, approval.HTTPAPIName("github"), name)
	assert.ErrorContains(t, name.UnmarshalText([]byte("GitHub")), `invalid API name "GitHub"`)

	var scheme AuthScheme
	require.NoError(t, scheme.UnmarshalText([]byte("none")))
	assert.Equal(t, NoAuth, scheme)
	assert.ErrorContains(t, scheme.UnmarshalText([]byte("Bearer")), `unknown auth "Bearer"`)
}

// A route marshals its host when it has one, and omits the zero host.
func TestRouteMarshalsItsHost(t *testing.T) {
	out, err := yaml.Marshal(Route{Host: HostPattern{approval.NewHTTPHost("api.github.com")}, Auth: NoAuth})
	require.NoError(t, err)
	assert.Equal(t, "host: api.github.com\nauth: none\n", string(out))

	out, err = yaml.Marshal(Route{Auth: NoAuth})
	require.NoError(t, err)
	assert.Equal(t, "auth: none\n", string(out))
}

// A request finds the API of its host whatever the host's case, with or
// without a port, and an IPv6 host with or without brackets.
func TestAPILooksUpTheHostName(t *testing.T) {
	gh, local := &API{}, &API{}
	p := &Proxy{byHost: map[approval.HTTPHost]*API{approval.NewHTTPHost("API.github.com"): gh, approval.NewHTTPHost("::1"): local}}
	for hostport, want := range map[string]*API{
		"api.github.com:443": gh,
		"api.github.com":     gh,
		"API.GitHub.com":     gh,
		"[::1]":              local,
		"[::1]:443":          local,
	} {
		assert.Same(t, want, p.api(hostport), hostport)
	}
}

func hosts(names ...string) []approval.HTTPHost {
	out := make([]approval.HTTPHost, len(names))
	for i, n := range names {
		out[i] = approval.NewHTTPHost(n)
	}
	return out
}

// An approved request whose upstream round trip fails is recorded as an error.
func TestFailedUpstreamIsRecorded(t *testing.T) {
	logs := testutil.CaptureLogs(t, slog.LevelInfo)
	srv, _ := upstream(t)
	c := proxied(t, srv, "127.0.0.1", approvingReads())
	srv.Close()

	req := newRequest(t, "GET", srv.URL+"/api/search")
	req.Header.Set("Authorization", bearer(string(clientSecret)))
	if resp, err := c.Do(req); err == nil {
		resp.Body.Close()
	}

	rec := logs.Record(t, "http_request", map[string]any{"method": "GET", "url": srv.URL + "/api/search", "result": "error"})
	assert.Contains(t, rec, "error")
}
