package approval

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gopkg.in/yaml.v3"

	"github.com/nikicat/secrets-dispatcher/internal/dbus"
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

// A proxy client's name parses back, and nothing else parses.
func TestProxyClientNameUnmarshalText(t *testing.T) {
	for _, c := range []ProxyClientName{RemoteName("alice-laptop").Client(), ProfileName("work").Client()} {
		var got ProxyClientName
		require.NoError(t, got.UnmarshalText([]byte(c)), c)
		assert.Equal(t, c, got)
	}
	for _, text := range []string{"local", "ssh-agent", "alice-laptop", "remote:", "remote:Not A Slug", "profile:", "host:work"} {
		var got ProxyClientName
		assert.Error(t, got.UnmarshalText([]byte(text)), text)
	}
}

// A session name parses when it is a slug, and nothing else parses.
func TestSessionNameUnmarshalText(t *testing.T) {
	var got SessionName
	require.NoError(t, got.UnmarshalText([]byte("phone-2")))
	assert.Equal(t, SessionName("phone-2"), got)
	for _, text := range []string{"", "Phone", "a/b", "my phone", "-phone"} {
		assert.Error(t, got.UnmarshalText([]byte(text)), text)
	}
}

// A null or empty param value in config decodes to the zero Glob, which
// Validate refuses.
func TestValidateRejectsEmptyParamGlob(t *testing.T) {
	for _, doc := range []string{"params: {attributes.service: null}\n", "params: {attributes.service: ''}\n", "params:\n  owner: []\n"} {
		var c ConfigRule
		require.NoError(t, yaml.Unmarshal([]byte("action: approve\n"+doc), &c), doc)
		assert.ErrorIs(t, c.Resolve().Validate(), errEmptyGlob, doc)
	}
}

func TestRequestInfo_TypeFromPayload(t *testing.T) {
	sign := CommitSignInfoForTest("repo", "fix")
	attrs := dbus.Attributes{"service": "gh"}

	signReq := RequestInfo{Payload: sign}
	assert.Equal(t, RequestTypeGPGSign, signReq.Type())
	assert.Same(t, sign, signReq.Payload)
	_, ok := signReq.Search()
	assert.False(t, ok)

	searchReq := RequestInfo{Payload: SearchPayload{attrs}}
	assert.Equal(t, RequestTypeSearch, searchReq.Type())
	search, ok := searchReq.Search()
	assert.True(t, ok)
	assert.Equal(t, attrs, search.Attributes)
}

// A rule matches the operations it names, and a request that lacks one of its
// parameters does not match it.
func TestRuleMatchesOperationAndParams(t *testing.T) {
	local := SenderInfo{Client: ClientLocal}
	r := ConfigRule{Action: RuleDeny, Operation: Globs{MustGlob("secret.*")}, Params: map[ParamName]Globs{"attributes.service": {MustGlob("*")}}}.Resolve()
	item := ItemInCollectionForTest("login", "1")
	item.Attributes = dbus.Attributes{"service": "gh"}

	assert.True(t, r.matches(RequestInfo{Payload: GetSecretPayload{Objects: SecretObjects{item}}, SenderInfo: local}))
	assert.True(t, r.matches(RequestInfo{Payload: SearchPayload{dbus.Attributes{"service": "gh"}}, SenderInfo: local}))
	assert.False(t, r.matches(RequestInfo{Payload: SearchPayload{}, SenderInfo: local}), "no such parameter")
	assert.False(t, r.matches(RequestInfo{Payload: SSHSignPayload{Fingerprint: "SHA256:abc"}, SenderInfo: local}), "another operation")
	assert.True(t, ConfigRule{Action: RuleDeny}.Resolve().matches(RequestInfo{Payload: SSHSignPayload{Fingerprint: "SHA256:abc"}, SenderInfo: local}), "a rule without an operation matches every operation")
}

// A rule matches an HTTP request by its full operation name and its path
// parameters.
func TestRuleMatchesHTTPOperations(t *testing.T) {
	remote := SenderInfo{Client: "remote:laptop"}
	r := ConfigRule{Action: RuleApprove, Client: MustGlobs("remote:*"), Operation: MustGlobs("github.repos.*"),
		Params: map[ParamName]Globs{"owner": MustGlobs("alice")}}.Resolve()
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
		r := ConfigRule{Action: action, Client: MustGlobs("*"), Params: map[ParamName]Globs{ParamRef: MustGlobs("refs/heads/main")}}.Resolve()
		return r.matches(RequestInfo{Payload: push})
	}
	assert.False(t, matches(RuleApprove), "approve needs every value")
	assert.True(t, matches(RuleDeny), "deny needs any value")
}

// Config spells a rule's client, operation and params, and still refuses an
// unknown key inside a rule. A request from any listed client matches.
func TestRuleYAML(t *testing.T) {
	r, err := decodeRule("action: approve\nclient: [remote:laptop, remote:ci]\noperation: github.git.push\nparams: {ref: [refs/heads/main, refs/heads/dev]}\n")
	require.NoError(t, err)
	assert.Equal(t, ConfigRule{Action: RuleApprove, Client: MustGlobs("remote:laptop", "remote:ci"), Operation: MustGlobs("github.git.push"),
		Params: map[ParamName]Globs{ParamRef: MustGlobs("refs/heads/main", "refs/heads/dev")}}, r)
	push := HTTPRequestPayload{Op: "github.git.push", Parameters: Params{{Name: ParamRef, Values: []string{"refs/heads/main"}}}}
	for _, client := range []ClientName{"remote:laptop", "remote:ci"} {
		assert.True(t, r.matches(RequestInfo{Payload: push, SenderInfo: SenderInfo{Client: client}}), client)
	}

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

// A rule that names exactly gpg.sign reads as gpg.sign.*, which matches each
// kind of object signed (ADR 0024).
func TestRuleYAML_OldGPGSign(t *testing.T) {
	r, err := decodeRule("operation: [gpg.sign, gpg.sign.tag, ssh.sign]\n")
	require.NoError(t, err)
	assert.Equal(t, Globs{MustGlob("gpg.sign.*"), MustGlob("gpg.sign.tag"), MustGlob("ssh.sign")}, r.Operation)
	for _, op := range []OperationName{OperationGPGSignCommit, OperationGPGSignTag, OperationGPGSignPush} {
		assert.True(t, r.Operation.Matches(string(op)), op)
	}
}

func decodeRule(doc string) (ConfigRule, error) {
	var r ConfigRule
	dec := yaml.NewDecoder(strings.NewReader(doc))
	dec.KnownFields(true)
	return r, dec.Decode(&r)
}

func TestConfigRuleResolve(t *testing.T) {
	assert.Equal(t, ConfigRule{Action: RuleApprove, Client: MustGlobs("local")}, ConfigRule{Action: RuleApprove}.Resolve())
	assert.Equal(t, ConfigRule{Action: RuleDeny, Client: MustGlobs("*")}, ConfigRule{Action: RuleDeny}.Resolve())
	assert.Equal(t, ConfigRule{Action: RuleDeny, Client: MustGlobs("remote:*")}, ConfigRule{Action: RuleDeny, Client: MustGlobs("remote:*")}.Resolve())
}
