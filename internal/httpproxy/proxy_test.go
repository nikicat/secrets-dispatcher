package httpproxy

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"io"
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

	"github.com/nikicat/secrets-dispatcher/internal/approval"
	dbustypes "github.com/nikicat/secrets-dispatcher/internal/dbus"
)

const (
	remote      approval.ClientName = "remote:laptop"
	placeholder Placeholder         = "PLACEHOLDER"
	token       Secret              = "ghp_real"
)

var tokenItem = dbustypes.Attributes{"service": "github"}

type fakeSecrets map[string]Secret

func (f fakeSecrets) Secret(_ context.Context, item dbustypes.Attributes) (Secret, error) {
	return f[item["service"]], nil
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

// Starts the proxy in front of srv, with the token pinned to the given host,
// and returns a client that sends through it and trusts the service's CA and
// srv's certificate.
func proxied(t *testing.T, srv *httptest.Server, host string, mgr *approval.Manager) *http.Client {
	ca := caFor(t, "github", host)
	upstreamRoots := x509.NewCertPool()
	upstreamRoots.AddCert(srv.Certificate())

	handler, err := New(Config{
		Client:      remote,
		Credentials: []Credential{{Service: "github", Item: tokenItem, Hosts: hosts(host), Placeholder: placeholder, CA: ca}},
		Secrets:     fakeSecrets{"github": token},
		Manager:     mgr,
		RootCAs:     upstreamRoots,
	})
	require.NoError(t, err)
	p := httptest.NewServer(handler)
	t.Cleanup(p.Close)

	clientRoots := upstreamRoots.Clone()
	clientRoots.AddCert(ca.Leaf)
	proxyURL, _ := url.Parse(p.URL)
	return &http.Client{Transport: &http.Transport{
		Proxy:           http.ProxyURL(proxyURL),
		TLSClientConfig: &tls.Config{RootCAs: clientRoots},
	}, Timeout: 10 * time.Second}
}

func send(t *testing.T, c *http.Client, req *http.Request) (int, string) {
	t.Helper()
	resp, err := c.Do(req)
	require.NoError(t, err)
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(body)
}

func rule(action approval.RuleAction, m approval.HTTPMatcher) approval.TrustRule {
	return approval.TrustRuleConfig{Action: action, Client: approval.MustGlob(string(remote)), Payload: &m}.Resolve()
}

func newRequest(t *testing.T, method, url, contentType, body string) *http.Request {
	req, err := http.NewRequest(method, url, strings.NewReader(body))
	require.NoError(t, err)
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	return req
}

// A request that a rule approves reaches the pinned host with the token in
// place of the placeholder, in a header, the query and Basic auth.
func TestRuleApprovedRequestGetsToken(t *testing.T) {
	srv, got := upstream(t)
	mgr := approval.NewManagerForTest(approval.ManagerConfig{TrustRules: []approval.TrustRule{
		rule(approval.RuleApprove, approval.HTTPMatcher{Method: approval.MustGlob("GET")}),
	}})
	c := proxied(t, srv, "127.0.0.1", mgr)

	req := newRequest(t, "GET", srv.URL+"/user?token="+string(placeholder), "", "")
	req.Header.Set("Authorization", "Bearer "+string(placeholder))
	status, _ := send(t, c, req)
	require.Equal(t, http.StatusOK, status)
	assert.Equal(t, seen{"Bearer " + string(token), "/user", "token=" + string(token)}, <-got)

	req = newRequest(t, "GET", srv.URL+"/repo.git/info/refs", "", "")
	req.SetBasicAuth("x-access-token", string(placeholder))
	status, _ = send(t, c, req)
	require.Equal(t, http.StatusOK, status)
	want := newRequest(t, "GET", "https://x/", "", "")
	want.SetBasicAuth("x-access-token", string(token))
	assert.Equal(t, want.Header.Get("Authorization"), (<-got).auth)
}

// A request that a deny rule matches never reaches the host.
func TestDenyRuleRefuses(t *testing.T) {
	srv, got := upstream(t)
	mgr := approval.NewManagerForTest(approval.ManagerConfig{TrustRules: []approval.TrustRule{
		rule(approval.RuleDeny, approval.HTTPMatcher{Path: approval.MustGlob("/mint")}),
	}})
	c := proxied(t, srv, "127.0.0.1", mgr)

	status, body := send(t, c, newRequest(t, "POST", srv.URL+"/mint", "", ""))
	assert.Equal(t, http.StatusForbidden, status)
	assert.Contains(t, body, "secrets-dispatcher")
	assert.Empty(t, got)
}

// A request that no rule decides waits for the user, who sees its body
// decoded, and goes through once approved.
func TestRequestWaitsForUser(t *testing.T) {
	srv, got := upstream(t)
	mgr := approval.NewManagerForTest(approval.ManagerConfig{Timeout: 10 * time.Second})
	c := proxied(t, srv, "127.0.0.1", mgr)

	go func() {
		if !assert.Eventually(t, func() bool { return len(mgr.Pending()) == 1 }, 5*time.Second, 10*time.Millisecond) {
			return
		}
		p := mgr.Pending()[0]
		assert.JSONEq(t, `{"channel":"C1","text":"hi"}`, string(p.Payload.(approval.HTTPRequestPayload).Body))
		assert.Equal(t, remote, p.SenderInfo.Client)
		assert.NoError(t, mgr.Approve(p.ID))
	}()
	req := newRequest(t, "POST", srv.URL+"/api/chat.postMessage", "application/x-www-form-urlencoded", "channel=C1&text=hi")
	req.Header.Set("Authorization", "Bearer "+string(placeholder))
	status, _ := send(t, c, req)
	require.Equal(t, http.StatusOK, status)
	assert.Equal(t, "Bearer "+string(token), (<-got).auth)
}

// A host that no credential is pinned to gets a plain tunnel: the client sees
// the host's own certificate, nothing asks, and the placeholder stays.
func TestUnpinnedHostIsTunnelled(t *testing.T) {
	srv, got := upstream(t)
	mgr := approval.NewManagerForTest(approval.ManagerConfig{})
	c := proxied(t, srv, "example.com", mgr)

	req := newRequest(t, "GET", srv.URL+"/", "", "")
	req.Header.Set("Authorization", "Bearer "+string(placeholder))
	status, _ := send(t, c, req)
	require.Equal(t, http.StatusOK, status)
	assert.Equal(t, "Bearer "+string(placeholder), (<-got).auth)
	assert.Empty(t, mgr.History())
}

// A pinned host takes the credential only over HTTPS.
func TestPinnedHostRefusesPlainHTTP(t *testing.T) {
	hits := 0
	srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { hits++ }))
	t.Cleanup(srv.Close)
	tlsSrv, _ := upstream(t)
	c := proxied(t, tlsSrv, "127.0.0.1", approval.NewManagerForTest(approval.ManagerConfig{}))

	status, _ := send(t, c, newRequest(t, "GET", srv.URL+"/", "", ""))
	assert.Equal(t, http.StatusForbidden, status)
	assert.Zero(t, hits)
}

func TestBodyJSON(t *testing.T) {
	assert.JSONEq(t, `{"a":"1","b":["2","3"]}`, string(bodyJSON("application/x-www-form-urlencoded", []byte("a=1&b=2&b=3"))))
	assert.Equal(t, `{"query":"q"}`, string(bodyJSON("application/json; charset=utf-8", []byte(`{ "query": "q" }`))))
	assert.Nil(t, bodyJSON("application/x-git-receive-pack-request", []byte("0000")))
	assert.Nil(t, bodyJSON("application/json", []byte("{")))
	assert.Nil(t, bodyJSON("application/json", nil))
}

func TestTwoCredentialsOnOneHost(t *testing.T) {
	ca := caFor(t, "github", "api.github.com")
	cred := Credential{Hosts: hosts("api.github.com"), CA: ca}
	_, err := New(Config{Credentials: []Credential{cred, cred}})
	assert.ErrorContains(t, err, "two credentials are pinned to api.github.com")
}

// Returns the service's CA, made for the hosts.
func caFor(t *testing.T, service ServiceName, names ...string) tls.Certificate {
	caPEM, err := NewCA(service, hosts(names...))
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

// The CA signs for the pinned hosts and their subdomains, and a certificate
// it signs for any other name or address fails to verify.
func TestCASignsOnlyForPinnedHosts(t *testing.T) {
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

// Each service has its own CA, and New refuses a credential whose CA is made
// for other hosts than its own, such as another service's.
func TestEachServiceHasItsOwnCA(t *testing.T) {
	githubCA := caFor(t, "github", "api.github.com")
	slackCA := caFor(t, "slack", "slack.com")
	github := Credential{Service: "github", Hosts: hosts("api.github.com"), CA: githubCA}
	slack := Credential{Service: "slack", Hosts: hosts("slack.com"), CA: slackCA}
	_, err := New(Config{Credentials: []Credential{github, slack}})
	assert.NoError(t, err)

	slack.CA = githubCA
	_, err = New(Config{Credentials: []Credential{github, slack}})
	assert.ErrorContains(t, err, "slack: the CA is not made for exactly the hosts [slack.com]; make a new one")
	slack.CA = caFor(t, "local", "127.0.0.1")
	_, err = New(Config{Credentials: []Credential{github, slack}})
	assert.ErrorContains(t, err, "slack: the CA is not made for exactly the hosts [slack.com]; make a new one")
	_, err = New(Config{Credentials: []Credential{{Service: "gcp"}}})
	assert.ErrorContains(t, err, "gcp: no CA")
}

// A request finds the credential pinned to its host whatever the host's case,
// with or without a port, and an IPv6 host with or without brackets.
func TestCredentialLooksUpTheHostName(t *testing.T) {
	gh, local := &Credential{}, &Credential{}
	p := &proxy{pinned: map[approval.HTTPHost]*Credential{approval.NewHTTPHost("API.github.com"): gh, approval.NewHTTPHost("::1"): local}}
	for hostport, want := range map[string]*Credential{
		"api.github.com:443": gh,
		"api.github.com":     gh,
		"API.GitHub.com":     gh,
		"[::1]":              local,
		"[::1]:443":          local,
	} {
		assert.Same(t, want, p.credential(hostport), hostport)
	}
}

func hosts(names ...string) []approval.HTTPHost {
	out := make([]approval.HTTPHost, len(names))
	for i, n := range names {
		out[i] = approval.NewHTTPHost(n)
	}
	return out
}
