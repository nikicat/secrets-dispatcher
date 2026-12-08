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

func TestRuleValidate(t *testing.T) {
	ops := func(names ...string) Globs {
		gs := make(Globs, len(names))
		for i, n := range names {
			gs[i] = MustGlob(n)
		}
		return gs
	}
	tests := []struct {
		name    string
		rule    ConfigRule
		wantErr string
	}{
		{name: "approve every operation", rule: ConfigRule{}.Resolve()},
		{name: "deny a search", rule: ConfigRule{Action: RuleDeny, Operation: ops("secret.search")}.Resolve()},
		{name: "ignore a write", rule: ConfigRule{Action: RuleIgnore, Operation: ops("secret.write")}.Resolve()},
		{name: "ignore every operation", rule: ConfigRule{Action: RuleIgnore}.Resolve(), wantErr: `requires operation "secret.write"`},
		{name: "ignore a delete", rule: ConfigRule{Action: RuleIgnore, Operation: ops("secret.write", "secret.delete")}.Resolve(), wantErr: `requires operation "secret.write"`},
		{name: "empty operation glob", rule: ConfigRule{Operation: Globs{{}}}.Resolve(), wantErr: "operation: empty glob"},
		{name: "empty param glob", rule: ConfigRule{Params: map[ParamName]Globs{"attributes.service": {{}}}}.Resolve(), wantErr: "params: attributes.service: empty glob"},
		{name: "param without globs", rule: ConfigRule{Params: map[ParamName]Globs{"owner": {}}}.Resolve(), wantErr: "params: owner: empty glob"},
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

// A null or empty param value in config decodes to the zero Glob, which
// Validate refuses.
func TestValidateRejectsEmptyParamGlob(t *testing.T) {
	for _, doc := range []string{"params: {attributes.service: null}\n", "params: {attributes.service: ''}\n", "params:\n  owner: []\n"} {
		var c ConfigRule
		require.NoError(t, yaml.Unmarshal([]byte(doc), &c), doc)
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

// A rule matches the operations it names, and a request that lacks one of its
// parameters does not match it.
func TestRuleMatchesOperationAndParams(t *testing.T) {
	local := SenderInfo{Client: ClientLocal}
	r := ConfigRule{Action: RuleDeny, Operation: Globs{MustGlob("secret.*")}, Params: map[ParamName]Globs{"attributes.service": {MustGlob("*")}}}.Resolve()
	item := ItemInCollectionForTest("login", "1")
	item.Attributes = dbustypes.Attributes{"service": "gh"}

	assert.True(t, r.matches(RequestInfo{Payload: GetSecretPayload{Objects: SecretObjects{item}}, SenderInfo: local}))
	assert.True(t, r.matches(RequestInfo{Payload: SearchPayload{dbustypes.Attributes{"service": "gh"}}, SenderInfo: local}))
	assert.False(t, r.matches(RequestInfo{Payload: SearchPayload{}, SenderInfo: local}), "no such parameter")
	assert.False(t, r.matches(RequestInfo{Payload: SSHSignPayload{Fingerprint: "SHA256:abc"}, SenderInfo: local}), "another operation")
	assert.True(t, ConfigRule{Action: RuleDeny}.Resolve().matches(RequestInfo{Payload: SSHSignPayload{Fingerprint: "SHA256:abc"}, SenderInfo: local}), "a rule without an operation matches every operation")
}

// A rule matches an HTTP request by its full operation name and its path
// parameters.
func TestRuleMatchesHTTPOperations(t *testing.T) {
	remote := SenderInfo{Client: "remote:laptop"}
	r := ConfigRule{Action: RuleApprove, Client: MustGlob("remote:*"), Operation: Globs{MustGlob("github.repos.*")},
		Params: map[ParamName]Globs{"owner": {MustGlob("alice")}}}.Resolve()
	req := func(op OperationName, owner ...string) RequestInfo {
		p := HTTPRequestPayload{Op: op}
		if owner != nil {
			p.Parameters = Params{{Name: "owner", Values: owner}, {Name: "repo", Values: []string{"x"}}}
		}
		return RequestInfo{Payload: p, SenderInfo: remote}
	}

	assert.True(t, r.matches(req("github.repos.get", "alice")))
	assert.False(t, r.matches(req("slack.repos.get", "alice")), "another API")
	assert.False(t, r.matches(req("github.issues.comment", "alice")), "another operation")
	assert.False(t, r.matches(req("github.repos.get", "bob")), "another parameter value")
	assert.False(t, r.matches(req("github.repos.get")), "no such parameter")
	assert.False(t, r.matches(RequestInfo{Payload: GetSecretPayload{}, SenderInfo: remote}), "another type")
}

// A parameter with several values matches an approve rule when every value
// matches, and a deny rule when any does (ADR 0005).
func TestRuleParamWithSeveralValues(t *testing.T) {
	push := HTTPRequestPayload{Op: "github.git.push", Parameters: Params{{Name: ParamRef, Values: []string{"refs/tags/v1", "refs/heads/main"}}}}
	matches := func(action RuleAction) bool {
		r := ConfigRule{Action: action, Client: MustGlob("*"), Params: map[ParamName]Globs{ParamRef: {MustGlob("refs/heads/main")}}}.Resolve()
		return r.matches(RequestInfo{Payload: push})
	}
	assert.False(t, matches(RuleApprove), "approve needs every value")
	assert.True(t, matches(RuleDeny), "deny needs any value")
}

// Config spells a rule's operation and params, and still refuses an unknown
// key inside a rule.
func TestRuleYAML(t *testing.T) {
	r, err := decodeRule("action: approve\noperation: github.git.push\nparams: {ref: [refs/heads/main, refs/heads/dev]}\n")
	require.NoError(t, err)
	assert.Equal(t, ConfigRule{Action: RuleApprove, Operation: Globs{MustGlob("github.git.push")},
		Params: map[ParamName]Globs{ParamRef: {MustGlob("refs/heads/main"), MustGlob("refs/heads/dev")}}}, r)

	_, err = decodeRule("action: approve\noperaton: x\n")
	assert.ErrorContains(t, err, "operaton")
}

// The keys of the rules before ADR 0020 read into operation and params.
func TestRuleYAML_LegacyKeys(t *testing.T) {
	r, err := decodeRule("action: deny\nrequest_types: [get_secret, search]\nsecret: {collection: login, attributes: {service: gh*}}\n")
	require.NoError(t, err)
	assert.Equal(t, ConfigRule{Action: RuleDeny, Operation: Globs{LiteralGlob("secret.read"), LiteralGlob("secret.search")},
		Params: map[ParamName]Globs{ParamCollection: {MustGlob("login")}, "attributes.service": {MustGlob("gh*")}}}, r)

	r, err = decodeRule("secret: {label: x}\n")
	require.NoError(t, err)
	assert.Equal(t, Globs{LiteralGlob("secret.read"), LiteralGlob("secret.unlock"), LiteralGlob("secret.write"), LiteralGlob("secret.delete")}, r.Operation)

	r, err = decodeRule("search_attributes: {service: gh}\n")
	require.NoError(t, err)
	assert.Equal(t, ConfigRule{Operation: Globs{LiteralGlob("secret.search")}, Params: map[ParamName]Globs{"attributes.service": {MustGlob("gh")}}}, r)

	_, err = decodeRule("request_types: [http_request]\n")
	assert.ErrorContains(t, err, "has no one operation")
	_, err = decodeRule("request_types: [get_secret]\noperation: secret.read\n")
	assert.ErrorContains(t, err, "cannot go with")
}

func decodeRule(doc string) (ConfigRule, error) {
	var r ConfigRule
	dec := yaml.NewDecoder(strings.NewReader(doc))
	dec.KnownFields(true)
	return r, dec.Decode(&r)
}

// An omitted action approves, and an omitted client is every client for a deny
// rule and the session bus for any other.
func TestConfigRuleResolve(t *testing.T) {
	assert.Equal(t, ConfigRule{Action: RuleApprove, Client: MustGlob("local")}, ConfigRule{}.Resolve())
	assert.Equal(t, ConfigRule{Action: RuleDeny, Client: MustGlob("*")}, ConfigRule{Action: RuleDeny}.Resolve())
	assert.Equal(t, ConfigRule{Action: RuleDeny, Client: MustGlob("remote:*")}, ConfigRule{Action: RuleDeny, Client: MustGlob("remote:*")}.Resolve())
}
