package approval

import (
	"encoding/json"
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
		{name: "approve with no request types", rule: TrustRule{Action: RuleApprove}},
		{name: "deny a search", rule: TrustRule{Action: RuleDeny, RequestTypes: []RequestType{RequestTypeSearch}}},
		{name: "ignore a write", rule: TrustRule{Action: RuleIgnore, RequestTypes: []RequestType{RequestTypeWrite}}},
		{
			name:    "signing request type",
			rule:    TrustRule{Action: RuleApprove, RequestTypes: []RequestType{RequestTypeGPGSign}},
			wantErr: `invalid request_type "gpg_sign"`,
		},
		{
			name:    "ignore with no request types",
			rule:    TrustRule{Action: RuleIgnore},
			wantErr: "requires non-empty request_types",
		},
		{
			name:    "ignore a non-write type",
			rule:    TrustRule{Action: RuleIgnore, RequestTypes: []RequestType{RequestTypeWrite, RequestTypeDelete}},
			wantErr: `got "delete"`,
		},
		{
			name:    "zero attribute glob",
			rule:    TrustRule{Secret: &SecretMatcher{Attributes: map[string]Glob{"service": {}}}},
			wantErr: "secret.attributes: service: empty glob; omit the key",
		},
		{
			name:    "zero search attribute glob",
			rule:    TrustRule{SearchAttributes: map[string]Glob{"service": {}}},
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
	var r TrustRule
	require.NoError(t, json.Unmarshal([]byte(`{"secret": {"attributes": {"service": null}}}`), &r))
	assert.ErrorIs(t, r.Validate(), errEmptyGlob)

	r = TrustRule{}
	require.NoError(t, yaml.Unmarshal([]byte("search_attributes:\n  service:\n"), &r))
	assert.ErrorIs(t, r.Validate(), errEmptyGlob)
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
	r := TrustRule{Action: RuleDeny, Secret: &SecretMatcher{Attributes: map[string]Glob{"service": MustGlob("*")}}}
	assert.False(t, r.matches(RequestInfo{Payload: SearchPayload{}, SenderInfo: SenderInfo{Client: ClientLocal}}))
}

func TestTrustRuleSearchAttributesMatchOnlySearch(t *testing.T) {
	r := TrustRule{Action: RuleApprove, SearchAttributes: map[string]Glob{"service": MustGlob("*")}}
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
	withSecret := TrustRule{Action: RuleDeny, Secret: &SecretMatcher{Attributes: map[string]Glob{"fingerprint": MustGlob("*")}}}
	assert.False(t, withSecret.matches(sign))
	assert.True(t, (&TrustRule{Action: RuleDeny}).matches(sign))
}

// A rule is refused at load when one of its request types is a kind its secret
// or search_attributes matcher does not fit (ADR 0015).
func TestTrustRuleValidate_MatcherFitsTypes(t *testing.T) {
	secret := &SecretMatcher{Collection: MustGlob("login")}
	search := map[string]Glob{"service": MustGlob("gh")}
	for _, tc := range []struct {
		name string
		rule TrustRule
		ok   bool
	}{
		{"secret for get_secret", TrustRule{RequestTypes: []RequestType{RequestTypeGetSecret, RequestTypeWrite}, Secret: secret}, true},
		{"secret for any type", TrustRule{Secret: secret}, true},
		{"secret for search", TrustRule{RequestTypes: []RequestType{RequestTypeGetSecret, RequestTypeSearch}, Secret: secret}, false},
		{"search_attributes for search", TrustRule{RequestTypes: []RequestType{RequestTypeSearch}, SearchAttributes: search}, true},
		{"search_attributes for get_secret", TrustRule{RequestTypes: []RequestType{RequestTypeGetSecret}, SearchAttributes: search}, false},
		{"both", TrustRule{Secret: secret, SearchAttributes: search}, false},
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
