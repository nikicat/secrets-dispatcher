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

// A proxy client parses back from its Client text, and nothing else parses.
func TestParseProxyClient(t *testing.T) {
	for _, c := range []ProxyClient{RemoteName("alice-laptop"), ProfileName("work")} {
		got, err := ParseProxyClient(string(c.Client()))
		require.NoError(t, err, c)
		assert.Equal(t, c, got)
	}
	for _, text := range []string{"local", "ssh-agent", "alice-laptop", "remote:", "remote:Not A Slug", "profile:", "host:work"} {
		_, err := ParseProxyClient(text)
		assert.Error(t, err, text)
	}
}

func TestProxyClientBus(t *testing.T) {
	assert.Equal(t, ClientName("alice-laptop"), RemoteName("alice-laptop").Bus())
	assert.Equal(t, ClientLocal, ProfileName("work").Bus())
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

// An omitted action approves, and an omitted client is every client for a deny
// rule and the session bus for any other.
func TestConfigRuleResolve(t *testing.T) {
	assert.Equal(t, ConfigRule{Action: RuleApprove, Client: MustGlob("local")}, ConfigRule{}.Resolve())
	assert.Equal(t, ConfigRule{Action: RuleDeny, Client: MustGlob("*")}, ConfigRule{Action: RuleDeny}.Resolve())
	assert.Equal(t, ConfigRule{Action: RuleDeny, Client: MustGlob("remote:*")}, ConfigRule{Action: RuleDeny, Client: MustGlob("remote:*")}.Resolve())
}
