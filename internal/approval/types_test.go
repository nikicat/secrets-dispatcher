package approval

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gopkg.in/yaml.v3"

	dbustypes "github.com/nikicat/secrets-dispatcher/internal/dbus"
	"github.com/nikicat/secrets-dispatcher/internal/unixsock"
)

func TestClientFromSocket(t *testing.T) {
	tests := []struct {
		path unixsock.Path
		want ClientName
	}{
		{"/path/to/myserver.sock", "myserver"},
		{"relative/path.sock", "path"},
		{"/run/myserver", "myserver"},
	}
	for _, tc := range tests {
		got, err := ClientFromSocket(tc.path)
		assert.NoError(t, err, tc.path)
		assert.Equal(t, tc.want, got, tc.path)
	}

	for _, path := range []unixsock.Path{"/run/local.sock", "/run/ssh-agent.sock", "/run/unknown", "/run/local", "/run/.sock", "/run/local.sock/"} {
		_, err := ClientFromSocket(path)
		assert.Error(t, err, path)
	}
}

func TestTrustedSignerValidate(t *testing.T) {
	assert.NoError(t, TrustedSigner{ExePath: "/usr/bin/nvim"}.Validate())
	assert.EqualError(t, TrustedSigner{RepoName: "dotfiles"}.Validate(), "exe_path is required")
}

func TestTrustRuleValidate(t *testing.T) {
	tests := []struct {
		name    string
		rule    TrustRule
		wantErr string
	}{
		{name: "approve with no request types", rule: TrustRuleConfig{Action: RuleApprove}.Resolve()},
		{name: "deny a search", rule: TrustRuleConfig{Action: RuleDeny, RequestTypes: []RequestType{RequestTypeSearch}}.Resolve()},
		{name: "ignore a write", rule: TrustRuleConfig{Action: RuleIgnore, RequestTypes: []RequestType{RequestTypeWrite}}.Resolve()},
		{
			name:    "signing request type",
			rule:    TrustRuleConfig{Action: RuleApprove, RequestTypes: []RequestType{RequestTypeGPGSign}}.Resolve(),
			wantErr: `invalid request_type "gpg_sign"`,
		},
		{
			name:    "ignore with no request types",
			rule:    TrustRuleConfig{Action: RuleIgnore}.Resolve(),
			wantErr: "requires non-empty request_types",
		},
		{
			name:    "ignore a non-write type",
			rule:    TrustRuleConfig{Action: RuleIgnore, RequestTypes: []RequestType{RequestTypeWrite, RequestTypeDelete}}.Resolve(),
			wantErr: `got "delete"`,
		},
		{
			name:    "zero attribute glob",
			rule:    TrustRuleConfig{Payload: &SecretMatcher{Attributes: map[string]Glob{"service": {}}}}.Resolve(),
			wantErr: "secret: attributes: service: empty glob; omit the key",
		},
		{
			name:    "zero search attribute glob",
			rule:    TrustRuleConfig{Payload: SearchMatcher{"service": {}}}.Resolve(),
			wantErr: "search_attributes: service: empty glob; omit the key",
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			err := tc.rule.Validate()
			if tc.wantErr == "" {
				assert.NoError(t, err)
			} else {
				assert.ErrorContains(t, err, tc.wantErr)
			}
		})
	}
}

// A null attribute value decodes to the zero Glob, which Validate rejects.
func TestValidateRejectsNullAttributeGlob(t *testing.T) {
	for _, doc := range []string{"secret: {attributes: {service: null}}\n", "search_attributes:\n  service:\n"} {
		var c TrustRuleConfig
		require.NoError(t, yaml.Unmarshal([]byte(doc), &c))
		assert.ErrorIs(t, c.Resolve().Validate(), errEmptyGlob, doc)
	}
}

func TestRequestInfo_TypeFromPayload(t *testing.T) {
	sign := CommitSignInfoForTest("repo", "fix")
	attrs := dbustypes.Attributes{"service": "gh"}

	signReq := RequestInfo{Payload: sign}
	assert.Equal(t, RequestTypeGPGSign, signReq.Type())
	got, ok := signReq.GPGSign()
	assert.True(t, ok)
	assert.Same(t, sign, got.Sign)
	_, ok = signReq.Search()
	assert.False(t, ok)
	_, ok = RequestInfo{Payload: (*GPGSignInfo)(nil)}.GPGSign()
	assert.False(t, ok)

	searchReq := RequestInfo{Payload: SearchPayload{attrs}}
	assert.Equal(t, RequestTypeSearch, searchReq.Type())
	search, ok := searchReq.Search()
	assert.True(t, ok)
	assert.Equal(t, attrs, search.Attributes)
	_, ok = searchReq.GPGSign()
	assert.False(t, ok)
}

// A search names no item, so a secret matcher has nothing to match, even one
// that a missing attribute would satisfy.
func TestTrustRuleSecretMatchesNoSearch(t *testing.T) {
	r := TrustRuleConfig{Action: RuleDeny, Payload: &SecretMatcher{Attributes: map[string]Glob{"service": MustGlob("*")}}}.Resolve()
	assert.False(t, r.matches(RequestInfo{Payload: SearchPayload{}, SenderInfo: SenderInfo{Client: ClientLocal}}))
}

func TestTrustRuleSearchAttributesMatchOnlySearch(t *testing.T) {
	r := TrustRuleConfig{Action: RuleApprove, Payload: SearchMatcher{"service": MustGlob("*")}}.Resolve()
	local := SenderInfo{Client: ClientLocal}

	assert.True(t, r.matches(RequestInfo{Payload: SearchPayload{map[string]string{"service": "gh"}}, SenderInfo: local}))
	assert.True(t, r.matches(RequestInfo{Payload: SearchPayload{}, SenderInfo: local}), "a missing attribute reads as empty")
	for _, rt := range []RequestType{RequestTypeGetSecret, RequestTypeDelete, RequestTypeWrite, RequestTypeUnlock} {
		assert.False(t, r.matches(RequestInfo{Payload: PayloadForTest(rt), SenderInfo: local}), rt)
	}
}

// A collection glob matches only objects that lie in a collection, so a "*"
// does not reach a path that names none.
func TestSecretMatcherCollectionNeedsCollection(t *testing.T) {
	sm := &SecretMatcher{Collection: MustGlob("*")}
	assert.True(t, sm.matchesItem(ItemInCollectionForTest("login", "1")))
	assert.False(t, sm.matchesItem(SecretObject{Path: "/org/freedesktop/secrets"}))
}

// An ssh_sign request names no Secret Service object, so a rule with a secret
// matcher never matches it, while one with only a process matcher does.
func TestTrustRuleSecretMatchesNoSSHSign(t *testing.T) {
	local := SenderInfo{Client: ClientLocal}
	sign := RequestInfo{Payload: SSHSignPayload{Fingerprint: "SHA256:abc"}, SenderInfo: local}
	withSecret := TrustRuleConfig{Action: RuleDeny, Payload: &SecretMatcher{Attributes: map[string]Glob{"fingerprint": MustGlob("*")}}}.Resolve()
	assert.False(t, withSecret.matches(sign))
	deny := TrustRuleConfig{Action: RuleDeny}.Resolve()
	assert.True(t, deny.matches(sign))
}

// A rule is refused at load when one of its request types is a kind its payload
// matcher does not fit (ADR 0015).
func TestTrustRuleValidate_MatcherFitsTypes(t *testing.T) {
	secret := &SecretMatcher{Collection: MustGlob("login")}
	search := SearchMatcher{"service": MustGlob("gh")}
	for _, tc := range []struct {
		name string
		rule TrustRule
		ok   bool
	}{
		{"secret for get_secret", TrustRuleConfig{RequestTypes: []RequestType{RequestTypeGetSecret, RequestTypeWrite}, Payload: secret}.Resolve(), true},
		{"secret for any type", TrustRuleConfig{Payload: secret}.Resolve(), true},
		{"secret for search", TrustRuleConfig{RequestTypes: []RequestType{RequestTypeGetSecret, RequestTypeSearch}, Payload: secret}.Resolve(), false},
		{"search_attributes for search", TrustRuleConfig{RequestTypes: []RequestType{RequestTypeSearch}, Payload: search}.Resolve(), true},
		{"search_attributes for get_secret", TrustRuleConfig{RequestTypes: []RequestType{RequestTypeGetSecret}, Payload: search}.Resolve(), false},
		{"http for http_request", TrustRuleConfig{RequestTypes: []RequestType{RequestTypeHTTP}, Payload: &HTTPMatcher{}}.Resolve(), true},
		{"http host with upper case", TrustRuleConfig{Payload: &HTTPMatcher{Host: MustGlob("API.github.com")}}.Resolve(), false},
		{"http for get_secret", TrustRuleConfig{RequestTypes: []RequestType{RequestTypeGetSecret}, Payload: &HTTPMatcher{}}.Resolve(), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := tc.rule.Validate()
			if tc.ok {
				assert.NoError(t, err)
			} else {
				assert.Error(t, err)
			}
		})
	}
}

// An http matcher matches the method, the host without its port and the path,
// and no request of another type, and no other matcher matches an HTTP
// request.
func TestTrustRuleHTTPMatchesOnlyHTTP(t *testing.T) {
	remote := SenderInfo{Client: "remote:laptop"}
	r := TrustRuleConfig{Action: RuleApprove, Client: MustGlob("remote:*"), Payload: &HTTPMatcher{
		Method: MustGlob("GET"), Host: MustGlob("api.github.com"), Path: MustGlob("/repos/*/*"),
	}}.Resolve()
	req := func(method, url string) RequestInfo {
		return RequestInfo{Payload: HTTPRequestPayload{Method: HTTPMethod(method), URL: HTTPURLForTest(url)}, SenderInfo: remote}
	}

	assert.True(t, r.matches(req("GET", "https://api.github.com:443/repos/alice/x?page=2")))
	assert.True(t, r.matches(req("GET", "https://API.GitHub.com/repos/alice/x")), "host names are case-insensitive")
	assert.False(t, r.matches(req("POST", "https://api.github.com/repos/alice/x")), "another method")
	assert.False(t, r.matches(req("GET", "https://github.com/repos/alice/x")), "another host")
	assert.False(t, r.matches(req("GET", "https://api.github.com/repos/alice/x/pulls")), "* stops at a slash")
	assert.False(t, r.matches(RequestInfo{Payload: GetSecretPayload{}, SenderInfo: remote}), "another type")

	withSecret := TrustRuleConfig{Action: RuleDeny, Payload: &SecretMatcher{}}.Resolve()
	assert.False(t, withSecret.matches(req("GET", "https://api.github.com/")))
}

// Config spells a rule's payload matcher under the key of its kind, takes at
// most one, and still refuses an unknown key inside a rule.
func TestTrustRuleYAML(t *testing.T) {
	decode := func(doc string) (TrustRuleConfig, error) {
		var r TrustRuleConfig
		dec := yaml.NewDecoder(strings.NewReader(doc))
		dec.KnownFields(true)
		return r, dec.Decode(&r)
	}

	r, err := decode("action: approve\nhttp: {method: GET, host: api.github.com}\n")
	require.NoError(t, err)
	assert.Equal(t, TrustRuleConfig{Action: RuleApprove, Payload: &HTTPMatcher{Method: MustGlob("GET"), Host: MustGlob("api.github.com")}}, r)
	out, err := yaml.Marshal(r)
	require.NoError(t, err)
	assert.Equal(t, "action: approve\nhttp:\n    method: GET\n    host: api.github.com\n", string(out))

	_, err = decode("secret: {label: x}\nsearch_attributes: {service: gh}\n")
	assert.ErrorContains(t, err, "together")
	_, err = decode("action: approve\nsecrt: {label: x}\n")
	assert.ErrorContains(t, err, "secrt")
}

// An omitted action approves, and an omitted client is every client for a deny
// rule and the session bus for any other.
func TestTrustRuleConfigResolve(t *testing.T) {
	assert.Equal(t, TrustRule{Action: RuleApprove, Client: MustGlob("local")}, TrustRuleConfig{}.Resolve())
	assert.Equal(t, TrustRule{Action: RuleDeny, Client: MustGlob("*")}, TrustRuleConfig{Action: RuleDeny}.Resolve())
	assert.Equal(t, TrustRule{Action: RuleDeny, Client: MustGlob("remote:*")}, TrustRuleConfig{Action: RuleDeny, Client: MustGlob("remote:*")}.Resolve())
}
