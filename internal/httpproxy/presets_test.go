package httpproxy

import (
	"bytes"
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gopkg.in/yaml.v3"

	"github.com/nikicat/secrets-dispatcher/internal/approval"
)

// Returns the API and the rules of a preset in docs/presets.
// TestPresetsAreValidConfigs in internal/config checks that the preset loads.
func loadPreset(t *testing.T, name string) (APIConfig, []approval.ConfigRule) {
	t.Helper()
	data := readPreset(t, name)
	var preset struct {
		Serve struct {
			APIs  APIConfigs            `yaml:"http_apis"`
			Rules []approval.ConfigRule `yaml:"rules"`
		} `yaml:"serve"`
	}
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	require.NoError(t, dec.Decode(&preset))
	require.Len(t, preset.Serve.APIs, 1)
	return preset.Serve.APIs[0], approval.ResolveRules(preset.Serve.Rules)
}

// Returns the file of a preset in docs/presets.
func readPreset(t *testing.T, name string) []byte {
	t.Helper()
	data, err := os.ReadFile("../../docs/presets/" + name + ".yaml")
	require.NoError(t, err)
	return data
}

// A proxy that serves a preset, in front of an upstream server that stands for
// every host of the preset's API.
type presetProxy struct {
	testProxy
	mgr *approval.Manager
	// What the upstream received. It is nil unless startPreset made the proxy.
	got chan seen
}

// Starts the proxy as servePreset does, in front of an upstream that records
// each request in got.
func startPreset(t *testing.T, name string) presetProxy {
	srv, got := upstream(t)
	p := servePreset(t, name, srv)
	p.got = got
	return p
}

// Starts the proxy for the preset in docs/presets with the given name, in
// front of srv.
func servePreset(t *testing.T, name string, srv *httptest.Server) presetProxy {
	api, rules := loadPreset(t, name)
	mgr := approval.NewManagerForTest(approval.ManagerConfig{Rules: rules, Timeout: 10 * time.Second})
	p := serveProxy(t, srv, api, mgr, func(px *Proxy) {
		px.transport.DialContext = func(ctx context.Context, network, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, network, srv.Listener.Addr().String())
		}
		px.transport.TLSClientConfig.ServerName = "example.com" // in srv's certificate
	})
	return presetProxy{testProxy: p, mgr: mgr}
}

// What a preset does with a request.
type presetOutcome int

const (
	passes presetOutcome = iota
	waits
	denied
)

// A request to an API of a preset, and what the preset does with it.
type presetCase struct {
	op                approval.OperationName
	method, url, body string
	contentType       string
	auth              string
	want              presetOutcome
}

// Returns how the request of a case with this outcome ends in the history.
func (o presetOutcome) resolution() approval.Resolution {
	if o == passes {
		return approval.ResolutionAutoApproved
	}
	return approval.ResolutionDenied
}

// Sends the case's request and checks its outcome. A request that waits is
// denied by the user, so it never goes upstream.
func (p presetProxy) check(t *testing.T, tc presetCase) {
	t.Helper()
	req, err := http.NewRequest(tc.method, tc.url, strings.NewReader(tc.body))
	require.NoError(t, err)
	req.Header.Set("Authorization", tc.auth)
	if tc.contentType != "" {
		req.Header.Set("Content-Type", tc.contentType)
	}
	if tc.want == waits {
		answerNext(t, p.mgr, (*approval.Manager).Deny)
	}
	status, _ := send(t, p.client, req)

	if tc.want == passes {
		if assert.Equal(t, http.StatusOK, status, tc.op) {
			<-p.got
		}
	} else {
		assert.Equal(t, http.StatusForbidden, status, tc.op)
	}
	entry := p.mgr.History()[0]
	assert.Equal(t, tc.op, entry.Request.Payload.Operation())
	assert.Equal(t, tc.want.resolution(), entry.Resolution, tc.op)
	assert.Empty(t, p.got, tc.op)
}

// Sends gh's and git's requests through the GitHub preset and checks which
// operation each runs and whether it passes, waits or is denied.
func TestGitHubPreset(t *testing.T) {
	p := startPreset(t, "github")
	tokenAuth := tokenHeader(string(clientSecret))
	gitAuth := basic("x-access-token", string(clientSecret))
	push := command(zeroHash, hashA, "refs/heads/main\x00report-status") + "0000PACK..."
	for _, tc := range []presetCase{
		{op: "github.users.getAuthenticated", method: "GET", url: "https://api.github.com/user", auth: tokenAuth},
		{op: "github.pulls.listFiles", method: "GET", url: "https://api.github.com/repos/alice/app/pulls/7/files", auth: tokenAuth},
		{op: "github.actions.downloadJobLogsForWorkflowRun", method: "GET", url: "https://api.github.com/repos/alice/app/actions/jobs/9/logs", auth: tokenAuth},
		{op: "github.search.issuesAndPullRequests", method: "GET", url: "https://api.github.com/search/issues?q=bug", auth: tokenAuth},
		{op: "github.graphql.query", method: "POST", url: "https://api.github.com/graphql", body: graphQLRequest(t, `{ viewer { login } }`), contentType: "application/json", auth: tokenAuth},
		{op: "github.git.refs", method: "GET", url: "https://github.com/alice/app.git/info/refs?service=git-upload-pack", auth: gitAuth},
		{op: "github.git.fetch", method: "POST", url: "https://github.com/alice/app.git/git-upload-pack", body: "0000", auth: gitAuth},

		{op: "github.issues.createComment", method: "POST", url: "https://api.github.com/repos/alice/app/issues/7/comments", body: `{"body":"hi"}`, contentType: "application/json", auth: tokenAuth, want: waits},
		{op: "github.repos.delete", method: "DELETE", url: "https://api.github.com/repos/alice/app", auth: tokenAuth, want: waits},
		{op: "github.graphql.createPullRequest", method: "POST", url: "https://api.github.com/graphql", body: graphQLRequest(t, `mutation { createPullRequest(input: {title: "t"}) { clientMutationId } }`), contentType: "application/json", auth: tokenAuth, want: waits},
		{op: "github.repos.createDeployKey", method: "POST", url: "https://api.github.com/repos/alice/app/keys", body: `{"key":"ssh-ed25519 AAAA"}`, contentType: "application/json", auth: tokenAuth, want: waits},
		{op: "github.git.push", method: "POST", url: "https://github.com/alice/app.git/git-receive-pack", body: push, auth: gitAuth, want: waits},

		{op: "github.actions.createRegistrationTokenForRepo", method: "POST", url: "https://api.github.com/repos/alice/app/actions/runners/registration-token", auth: tokenAuth, want: denied},
		{op: "github.oauth.accessToken", method: "POST", url: "https://github.com/login/oauth/access_token", want: denied},
	} {
		p.check(t, tc)
	}
}

// Returns the operations of the API under the "# Reads" comment of the Slack
// preset, up to the next comment.
func slackReads(t *testing.T, api *API) []string {
	t.Helper()
	var preset struct {
		Serve struct {
			APIs []struct {
				Operations []yaml.Node `yaml:"operations"`
			} `yaml:"http_apis"`
		} `yaml:"serve"`
	}
	require.NoError(t, yaml.Unmarshal(readPreset(t, "slack"), &preset))
	var reads []string
	inReads := false
	for _, n := range preset.Serve.APIs[0].Operations {
		if n.HeadComment != "" {
			inReads = n.HeadComment == "# Reads"
		}
		if inReads {
			var op Operation
			require.NoError(t, n.Decode(&op))
			reads = append(reads, string(api.operation(op.Name)))
		}
	}
	return reads
}

// Every read that the Slack preset declares is in its rule slack-reads, and
// nothing else is.
func TestSlackReadsAreApproved(t *testing.T) {
	api, rules := loadPreset(t, "slack")
	i := slices.IndexFunc(rules, func(r approval.ConfigRule) bool { return r.Name == "slack-reads" })
	require.GreaterOrEqual(t, i, 0, "rule slack-reads")
	var approved []string
	for _, g := range rules[i].Operation {
		approved = append(approved, g.String())
	}
	declared := slackReads(t, &API{APIConfig: api})
	require.NotEmpty(t, declared)
	assert.ElementsMatch(t, declared, approved)
}

// Sends Slack API requests through the Slack preset and checks which operation
// each runs and whether it passes, waits or is denied.
func TestSlackPreset(t *testing.T) {
	p := startPreset(t, "slack")
	auth := bearer(string(clientSecret))
	form := "application/x-www-form-urlencoded"
	for _, tc := range []presetCase{
		{op: "slack.conversations.history", method: "POST", url: "https://slack.com/api/conversations.history", body: "channel=C1", contentType: form, auth: auth},
		{op: "slack.auth.test", method: "POST", url: "https://slack.com/api/auth.test", auth: auth},
		{op: "slack.chat.postMessage", method: "POST", url: "https://slack.com/api/chat.postMessage", body: `{"channel":"C1","text":"hi"}`, contentType: "application/json", auth: auth, want: waits},
		{op: "slack.oauth.v2.access", method: "POST", url: "https://slack.com/api/oauth.v2.access", body: "code=x", contentType: form, auth: auth, want: denied},
	} {
		p.check(t, tc)
	}
}
