package httpproxy

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gopkg.in/yaml.v3"

	"github.com/nikicat/secrets-dispatcher/docs/presets"
	"github.com/nikicat/secrets-dispatcher/internal/approval"
	"github.com/nikicat/secrets-dispatcher/internal/texttmpl"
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
	require.NoError(t, unmarshalConfig(string(data), &preset))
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
	// Nil unless startPreset made the proxy.
	got chan seen
}

// Starts the proxy as servePreset does, in front of answeringUpstream.
func startPreset(t *testing.T, name string, answer upstreamAnswer) presetProxy {
	srv, got := answeringUpstream(t, answer)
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
	text              presetText           // unchecked when zero
	shown             approval.ShownFields // unchecked when nil
}

// The action, target and description that a request shows the user.
type presetText struct{ action, target, description string }

// Returns how the request of a case with this outcome ends in the history.
func (o presetOutcome) resolution() approval.Resolution {
	if o == passes {
		return approval.ResolutionApproved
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
		answerNext(t, p.mgr, approval.Denial(approval.SurfaceCLI))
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
	if tc.text != (presetText{}) {
		text := entry.Request.Text
		assert.Equal(t, tc.text, presetText{text.Action.String(), text.Target.String(), text.Description.String()}, tc.op)
	}
	if tc.shown != nil {
		assert.Equal(t, tc.shown, entry.Request.Payload.(approval.HTTPRequestPayload).Shown, tc.op)
	}
	assert.Equal(t, tc.want.resolution(), entry.Decision.Resolution(), tc.op)
	assert.Empty(t, p.got, tc.op)
}

const jsonType = "application/json"

// Sends each case's request through the preset with the given name, and checks
// which operation it runs and whether it passes, waits or is denied.
func checkPreset(t *testing.T, name string, cases []presetCase) {
	t.Helper()
	p := startPreset(t, name, nil)
	for _, tc := range cases {
		p.check(t, tc)
	}
}

func TestGitHubPreset(t *testing.T) {
	tokenAuth := tokenHeader(string(clientSecret))
	gitAuth := basic("x-access-token", string(clientSecret))
	push := command(zeroHash, hashA, "refs/heads/main\x00report-status") + "0000PACK..."
	checkPreset(t, "github", []presetCase{
		{op: "github.users.getAuthenticated", method: "GET", url: "https://api.github.com/user", auth: tokenAuth},
		{op: "github.pulls.listFiles", method: "GET", url: "https://api.github.com/repos/alice/app/pulls/7/files", auth: tokenAuth},
		{op: "github.eventSubscriptions.list", method: "GET", url: "https://api.github.com/event-subscriptions", auth: tokenAuth},
		{op: "github.eventSubscriptions.get", method: "GET", url: "https://api.github.com/event-subscriptions/s1", auth: tokenAuth},
		{op: "github.eventSubscriptions.listEvents", method: "GET", url: "https://api.github.com/event-subscriptions/s1/events", auth: tokenAuth},
		{op: "github.eventSubscriptions.create", method: "POST", url: "https://api.github.com/event-subscriptions", body: `{"resource_url": "https://github.com/alice/app/pull/7", "event_types": ["com.github.pull_request.state.changed.v1"]}`, contentType: jsonType, auth: tokenAuth, want: waits, text: presetText{"Subscribe to PR events", "https://github.com/alice/app/pull/7", `Events: ["com.github.pull_request.state.changed.v1"]`}},
		{op: "github.pulls.getReview", method: "GET", url: "https://api.github.com/repos/alice/app/pulls/7/reviews/9", auth: tokenAuth},
		{op: "github.reactions.listForIssueComment", method: "GET", url: "https://api.github.com/repos/alice/app/issues/comments/5/reactions", auth: tokenAuth},
		{op: "github.repos.compareCommits", method: "GET", url: "https://api.github.com/repos/alice/app/compare/main...fix/y", auth: tokenAuth},
		{op: "github.repos.getBranch", method: "GET", url: "https://api.github.com/repos/alice/app/branches/fix/y", auth: tokenAuth},
		{op: "github.repos.getCommit", method: "GET", url: "https://api.github.com/repos/alice/app/commits/feat/x", auth: tokenAuth},
		{op: "github.repos.getCombinedStatusForRef", method: "GET", url: "https://api.github.com/repos/alice/app/commits/feat/x/status", auth: tokenAuth},
		{op: "github.repos.getBranchRules", method: "GET", url: "https://api.github.com/repos/alice/app/rules/branches/fix/y", auth: tokenAuth},
		{op: "github.repos.getReleaseByTag", method: "GET", url: "https://api.github.com/repos/alice/app/releases/tags/lib/v1.0.0", auth: tokenAuth},
		{op: "github.repos.getContent", method: "GET", url: "https://api.github.com/repos/alice/app/contents/app/package.json", auth: tokenAuth},
		{op: "github.git.getRef", method: "GET", url: "https://api.github.com/repos/alice/app/git/ref/heads/main", auth: tokenAuth},
		{op: "github.git.listRefs", method: "GET", url: "https://api.github.com/repos/alice/app/git/refs/tags/v1.0.0", auth: tokenAuth},
		{op: "github.repos.listDeploymentStatuses", method: "GET", url: "https://api.github.com/repos/alice/app/deployments/3/statuses", auth: tokenAuth},
		{op: "github.actions.downloadJobLogsForWorkflowRun", method: "GET", url: "https://api.github.com/repos/alice/app/actions/jobs/9/logs", auth: tokenAuth},
		{op: "github.search.issuesAndPullRequests", method: "GET", url: "https://api.github.com/search/issues?q=bug", auth: tokenAuth},
		{op: "github.graphql.query", method: "POST", url: "https://api.github.com/graphql", body: graphQLRequest(t, `{ viewer { login } }`), contentType: jsonType, auth: tokenAuth},
		{op: "github.git.refs", method: "GET", url: "https://github.com/alice/app.git/info/refs?service=git-upload-pack", auth: gitAuth},
		{op: "github.git.fetch", method: "POST", url: "https://github.com/alice/app.git/git-upload-pack", body: "0000", auth: gitAuth},

		{op: "github.issues.createComment", method: "POST", url: "https://api.github.com/repos/alice/app/issues/7/comments", body: `{"body":"hi"}`, contentType: jsonType, auth: tokenAuth, want: waits, text: presetText{"Comment", "alice/app#7", "hi"}},
		{op: "github.repos.delete", method: "DELETE", url: "https://api.github.com/repos/alice/app", auth: tokenAuth, want: waits},
		{op: "github.graphql.createPullRequest", method: "POST", url: "https://api.github.com/graphql", body: graphQLRequest(t, `mutation { createPullRequest(input: {title: "t"}) { clientMutationId } }`), contentType: jsonType, auth: tokenAuth, want: waits, text: presetText{"Open PR", "", "t\n→"}},
		{op: "github.repos.createDeployKey", method: "POST", url: "https://api.github.com/repos/alice/app/keys", body: `{"key":"ssh-ed25519 AAAA"}`, contentType: jsonType, auth: tokenAuth, want: waits},
		{op: "github.git.deleteRef", method: "DELETE", url: "https://api.github.com/repos/alice/app/git/refs/heads/fix/y", auth: tokenAuth, want: waits},
		{op: "github.issues.removeLabel", method: "DELETE", url: "https://api.github.com/repos/alice/app/issues/7/labels/kind/bug", auth: tokenAuth, want: waits},
		{op: "github.git.push", method: "POST", url: "https://github.com/alice/app.git/git-receive-pack", body: push, auth: gitAuth, want: waits, text: presetText{"Push", "alice/app.git", ""}},
		// A write that check-presets.py generated shows the body fields that the write sets, such as a repo made public.
		{op: "github.repos.update", method: "PATCH", url: "https://api.github.com/repos/alice/app", body: `{"private": false}`, contentType: jsonType, auth: tokenAuth, want: waits, text: presetText{"Update repo", "alice/app", "private: false"}, shown: approval.ShownFields{{Path: "private", Value: json.RawMessage("false")}}},
		// A body field named like a path parameter, such as a variable's new name, leaves the target naming what the request acts on (ADR 0019).
		{op: "github.actions.updateRepoVariable", method: "PATCH", url: "https://api.github.com/repos/alice/app/actions/variables/FOO", body: `{"name": "BAR"}`, contentType: jsonType, auth: tokenAuth, want: waits, text: presetText{"Update repo variable", "alice/app/FOO", "name: BAR"}, shown: approval.ShownFields{{Path: "name", Value: json.RawMessage(`"BAR"`)}}},

		{op: "github.actions.createRegistrationTokenForRepo", method: "POST", url: "https://api.github.com/repos/alice/app/actions/runners/registration-token", auth: tokenAuth, want: denied},
		{op: "github.oauth.accessToken", method: "POST", url: "https://github.com/login/oauth/access_token", want: denied},
	})
}

// Answers a GitHub lookup of repo 123 with alice/app, and of any other repo id
// with 404. A request with a query is no lookup.
func answerRepositoryID(w http.ResponseWriter, r *http.Request) bool {
	if r.URL.RawQuery != "" || strings.Count(r.URL.Path, "/") != 2 || !strings.HasPrefix(r.URL.Path, "/repositories/") {
		return false
	}
	if r.URL.Path == "/repositories/123" {
		io.WriteString(w, `{"id": 123, "full_name": "alice/app"}`)
	} else {
		http.NotFound(w, r)
	}
	return true
}

// The github preset's alias reads /repositories/{repository_id} as Alias says
// (ADR 0019).
func TestGitHubPresetReadsRepositoryIDs(t *testing.T) {
	p := startPreset(t, "github", answerRepositoryID)
	auth := tokenHeader(string(clientSecret))
	for _, tc := range []presetCase{
		{op: "github.repos.listCommits", method: "GET", url: "https://api.github.com/repositories/123/commits?page=2", auth: auth, text: presetText{"github.repos.listCommits", "alice/app", ""}},
		{op: "github.repos.get", method: "GET", url: "https://api.github.com/repositories/123?per_page=1", auth: auth},
		{op: "github.secretScanning.listAlertsForRepo", method: "GET", url: "https://api.github.com/repositories/123/secret-scanning/alerts", auth: auth, want: denied},
		{op: "github.issues.createComment", method: "POST", url: "https://api.github.com/repositories/123/issues/7/comments", body: `{"body":"hi"}`, contentType: jsonType, auth: auth, want: waits, text: presetText{"Comment", "alice/app#7", "hi"}},
	} {
		p.check(t, tc)
	}

	req := newRequest(t, "GET", "https://api.github.com/repositories/123/pulls?page=3")
	req.Header.Set("Authorization", auth)
	status, _ := send(t, p.client, req)
	require.Equal(t, http.StatusOK, status)
	assert.Equal(t, seen{tokenHeader(token), "/repositories/123/pulls", "page=3"}, <-p.got, "the request goes upstream as it came")

	before := len(p.mgr.History())
	req = newRequest(t, "GET", "https://api.github.com/repositories/999/commits")
	req.Header.Set("Authorization", auth)
	status, body := send(t, p.client, req)
	assert.Equal(t, http.StatusBadGateway, status)
	assert.Contains(t, body, `cannot read /repositories/{repository_id} as /repos/{owner}/{repo}: lookup "repositoryPath" failed: upstream answered 404 Not Found`)
	assert.Len(t, p.mgr.History(), before, "nobody is asked")
	assert.Empty(t, p.got)
}

// Returns the operations of the preset's API under the heading comment, up to
// the next comment.
func presetSection(t *testing.T, name, heading string) []approval.OperationName {
	t.Helper()
	cfg, _ := loadPreset(t, name)
	var preset struct {
		Serve struct {
			APIs []struct {
				Operations []yaml.Node `yaml:"operations"`
			} `yaml:"http_apis"`
		} `yaml:"serve"`
	}
	require.NoError(t, yaml.Unmarshal(readPreset(t, name), &preset))
	var section []approval.OperationName
	inSection := false
	for _, n := range preset.Serve.APIs[0].Operations {
		if n.HeadComment != "" {
			inSection = n.HeadComment == heading
		}
		if inSection {
			var op Operation
			require.NoError(t, n.Decode(&op))
			section = append(section, op.Name.in(cfg.Name))
		}
	}
	require.NotEmpty(t, section, heading)
	return section
}

func ruleNamed(t *testing.T, rules []approval.ConfigRule, name approval.RuleLabel) approval.ConfigRule {
	t.Helper()
	i := slices.IndexFunc(rules, func(r approval.ConfigRule) bool { return r.Name == name })
	require.GreaterOrEqual(t, i, 0, "rule %s", name)
	return rules[i]
}

// Every read that the Slack and Grafana presets declare is in their rule
// <preset>-reads, and nothing else is.
func TestReadsAreApproved(t *testing.T) {
	for _, name := range []string{"slack", "grafana"} {
		t.Run(name, func(t *testing.T) {
			_, rules := loadPreset(t, name)
			var approved []approval.OperationName
			for _, g := range ruleNamed(t, rules, approval.RuleLabel(name+"-reads")).Operation {
				approved = append(approved, approval.OperationName(g.String()))
			}
			assert.ElementsMatch(t, presetSection(t, name, "# Reads"), approved)
		})
	}
}

// Returns the names of the presets that the binary embeds.
func presetNames(t *testing.T) []string {
	t.Helper()
	files, err := fs.Glob(presets.Files, "*.yaml")
	require.NoError(t, err)
	require.NotEmpty(t, files)
	var names []string
	for _, f := range files {
		names = append(names, strings.TrimSuffix(f, ".yaml"))
	}
	return names
}

// Returns a request that the operation matches. Each path parameter is x,
// except that each one named in empty is empty.
func exampleRequest(t *testing.T, cfg APIConfig, o plainOperation, empty ...approval.ParamName) httpRequest {
	t.Helper()
	host, err := cfg.host(o.URL.Host)
	require.NoError(t, err)
	var params approval.Params
	for _, p := range o.URL.Path.params() {
		value := "x"
		if slices.Contains(empty, p) {
			value = ""
		}
		params = append(params, approval.Param{Name: p, Values: []string{value}})
	}
	path, err := o.URL.Path.fill(params)
	require.NoError(t, err)
	return httpRequest{method: o.method, url: approval.HTTPURL{URL: url.URL{Scheme: "https", Host: host.String()}}, path: path}
}

// Returns the operation that the plain request runs.
func plainOperationOf(t *testing.T, plain *plainProtocol, r httpRequest) approval.OperationName {
	t.Helper()
	invs, _, err := plain.invocations(r)
	require.NoError(t, err, "%s %s", r.method, r.path)
	return invs[0].op.fullName
}

// No operation with a method sits behind an earlier one that takes all its
// requests (ADR 0019).
func TestPresetPlainOperationsAreReachable(t *testing.T) {
	for _, name := range presetNames(t) {
		t.Run(name, func(t *testing.T) {
			cfg, _ := loadPreset(t, name)
			resolved, err := cfg.resolve()
			require.NoError(t, err)
			plain := resolved.protocols.plain
			for _, o := range plain.ops {
				r := exampleRequest(t, cfg, o)
				assert.Equal(t, o.fullName, plainOperationOf(t, plain, r), "%s %s", r.method, r.path)
				checkTrailingRestReachable(t, cfg, plain, o)
			}
		})
	}
}

// Checks that a request ending in the slash before the trailing {name*} runs
// the operation. Without that slash, an operation at the bare prefix runs it
// instead when the preset has one (ADR 0019).
func checkTrailingRestReachable(t *testing.T, cfg APIConfig, plain *plainProtocol, o plainOperation) {
	t.Helper()
	rest, ok := o.URL.Path.rest()
	if !ok || !rest.trailing() {
		return
	}
	bare := exampleRequest(t, cfg, o, rest.name)
	slash := bare
	slash.path = append(slices.Clone(bare.path), "")
	assert.Equal(t, o.fullName, plainOperationOf(t, plain, slash), "%s %s/", slash.method, bare.path)
	want := o.fullName
	prefix := o.URL.Path.segments[:len(o.URL.Path.segments)-1]
	if i := slices.IndexFunc(plain.ops, func(s plainOperation) bool { return s.method == o.method && slices.Equal(s.URL.Path.segments, prefix) }); i >= 0 {
		want = plain.ops[i].fullName
	}
	assert.Equal(t, want, plainOperationOf(t, plain, bare), "%s %s", bare.method, bare.path)
}

// Each GitHub section's operations, and no others, match the section's rule.
func TestGitHubSectionsMatchTheirRules(t *testing.T) {
	cfg, rules := loadPreset(t, "github")
	for heading, rule := range map[string]approval.RuleLabel{
		"# Reads":                        "github-reads",
		"# New tokens, keys and sign-in": "github-new-tokens",
	} {
		section := presetSection(t, "github", heading)
		matches := ruleNamed(t, rules, rule).Operation
		for _, op := range cfg.Operations {
			name := op.Name.in(cfg.Name)
			assert.Equal(t, slices.Contains(section, name), matches.Matches(string(name)), "%s: %s", rule, name)
		}
	}
}

// A GitHub mutation names what it acts on only by a node id, so each one
// names its target, through a lookup where it needs one (ADR 0021).
func TestGitHubMutationsNameTheirTarget(t *testing.T) {
	cfg, _ := loadPreset(t, "github")
	for _, op := range cfg.Operations {
		if strings.HasPrefix(string(op.Name), "graphql.") && op.Name != "graphql.query" {
			assert.False(t, op.Target.IsZero(), op.Name)
		}
	}
}

// Answers GitHub's node lookup with a Node of the id asked for, its issue
// lookup with alice/app#7, and its viewer lookup with alice.
func answerGitHubLookups(w http.ResponseWriter, r *http.Request) bool {
	var lookup struct {
		Query     string
		Variables struct{ ID string }
	}
	if err := json.NewDecoder(r.Body).Decode(&lookup); err != nil {
		return false
	}
	switch {
	case strings.Contains(lookup.Query, "viewer"):
		io.WriteString(w, `{"data":{"viewer":{"login":"alice"}}}`)
	case strings.Contains(lookup.Query, "UniformResourceLocatable"):
		fmt.Fprintf(w, `{"data":{"node":{"__typename":"Node","id":%q}}}`, lookup.Variables.ID)
	default:
		io.WriteString(w, `{"data":{"node":{"number":7,"repository":{"nameWithOwner":"alice/app"}}}}`)
	}
	return true
}

// A hand-declared mutation target names what the request acts on from the
// fields it gives, and changeUserStatus names the viewer (ADR 0021).
func TestGitHubHandDeclaredTargets(t *testing.T) {
	p := startPreset(t, "github", answerGitHubLookups)
	auth := tokenHeader(string(clientSecret))
	mutation := func(op approval.OperationName, query string, text presetText) presetCase {
		return presetCase{op: op, method: "POST", url: "https://api.github.com/graphql", body: graphQLRequest(t, query), contentType: jsonType, auth: auth, want: waits, text: text}
	}
	for _, tc := range []presetCase{
		mutation("github.graphql.submitPullRequestReview", `mutation { submitPullRequestReview(input: {pullRequestId: "P1", event: APPROVE}) { clientMutationId } }`, presetText{"Submit pending PR review", "alice/app#7", "input.pullRequestId: P1\ninput.event: APPROVE"}),
		mutation("github.graphql.submitPullRequestReview", `mutation { submitPullRequestReview(input: {pullRequestReviewId: "R1", event: APPROVE}) { clientMutationId } }`, presetText{"Submit pending PR review", "Node R1", "input.pullRequestReviewId: R1\ninput.event: APPROVE"}),
		mutation("github.graphql.createSponsorship", `mutation { createSponsorship(input: {sponsorableLogin: "bob"}) { clientMutationId } }`, presetText{"Create sponsorship", "bob", "input.sponsorableLogin: bob"}),
		mutation("github.graphql.createSponsorship", `mutation { createSponsorship(input: {sponsorableId: "U1"}) { clientMutationId } }`, presetText{"Create sponsorship", "Node U1", "input.sponsorableId: U1"}),
		mutation("github.graphql.createCommitOnBranch", `mutation { createCommitOnBranch(input: {branch: {repositoryNameWithOwner: "alice/app", branchName: "main"}, message: {headline: "h"}, expectedHeadOid: "0"}) { clientMutationId } }`, presetText{"Commit to branch", "alice/app:main", "h"}),
		mutation("github.graphql.createCommitOnBranch", `mutation { createCommitOnBranch(input: {branch: {id: "B1"}, message: {headline: "h"}, expectedHeadOid: "0"}) { clientMutationId } }`, presetText{"Commit to branch", "Node B1", "h"}),
		mutation("github.graphql.changeUserStatus", `mutation { changeUserStatus(input: {emoji: ":x:"}) { clientMutationId } }`, presetText{"Update your status on GitHub", "alice", "input.emoji: :x:"}),
	} {
		p.check(t, tc)
	}
}

// Every GitHub operation that waits for approval names its action, rather
// than showing its operation name.
func TestGitHubApprovalsNameTheirAction(t *testing.T) {
	cfg, rules := loadPreset(t, "github")
	reads := ruleNamed(t, rules, "github-reads").Operation
	denied := ruleNamed(t, rules, "github-new-tokens").Operation
	for _, op := range cfg.Operations {
		name := string(op.Name.in(cfg.Name))
		if !reads.Matches(name) && !denied.Matches(name) {
			assert.False(t, op.Action.IsZero(), name)
		}
	}
}

// Every preset's actions load untruncated (ADR 0021).
func TestPresetActionsFit(t *testing.T) {
	for _, name := range presetNames(t) {
		var preset struct {
			Serve struct {
				APIs []struct {
					Operations []struct{ Name, Action string } `yaml:"operations"`
				} `yaml:"http_apis"`
			} `yaml:"serve"`
		}
		require.NoError(t, yaml.Unmarshal(readPreset(t, name), &preset))
		for _, api := range preset.Serve.APIs {
			for _, op := range api.Operations {
				assert.Equal(t, op.Action, approval.NewAction(op.Action).String(), "%s %s", name, op.Name)
			}
		}
	}
}

// The GitHub preset's lookups read the fields that GitHub's answers hold.
func TestGitHubLookupFormats(t *testing.T) {
	cfg, _ := loadPreset(t, "github")
	for name, tc := range map[string]struct {
		lookup       LookupName
		answer, want string
	}{
		"issue":                 {"issue", `{"data":{"node":{"number":35,"repository":{"nameWithOwner":"alice/app"}}}}`, "alice/app#35"},
		"comment on issue":      {"comment", `{"data":{"node":{"issue":{"number":35,"repository":{"nameWithOwner":"alice/app"}}}}}`, "alice/app#35"},
		"thread on PR":          {"comment", `{"data":{"node":{"pullRequest":{"number":36,"repository":{"nameWithOwner":"alice/app"}}}}}`, "alice/app#36"},
		"comment on discussion": {"comment", `{"data":{"node":{"discussion":{"number":37,"repository":{"nameWithOwner":"alice/app"}}}}}`, "alice/app#37"},
		"node by url":           {"node", `{"data":{"node":{"__typename":"Label","id":"L1","url":"https://github.com/alice/app/labels/bug"}}}`, "https://github.com/alice/app/labels/bug"},
		"node by link":          {"node", `{"data":{"node":{"__typename":"License","id":"L2","link":"https://choosealicense.com/licenses/mit/"}}}`, "https://choosealicense.com/licenses/mit/"},
		"node by null link":     {"node", `{"data":{"node":{"__typename":"PackageFile","id":"P1","link":null}}}`, "PackageFile P1"},
		"node without url":      {"node", `{"data":{"node":{"__typename":"Ref","id":"R1"}}}`, "Ref R1"},
		"viewer":                {"viewer", `{"data":{"viewer":{"login":"alice"}}}`, "alice"},
		"pullTitle":             {"pullTitle", `{"data":{"node":{"title":"Fix the build"}}}`, "Fix the build"},
		"pullTitleByNumber":     {"pullTitleByNumber", `{"number":35,"title":"Fix the build"}`, "Fix the build"},
		"eventSubscription":     {"eventSubscription", `{"id":"s1","resource_url":"https://github.com/alice/app/pull/7"}`, "https://github.com/alice/app/pull/7"},
		"repositoryPath":        {"repositoryPath", `{"id":123,"full_name":"alice/app"}`, "/repos/alice/app"},
	} {
		values, err := readAnswer(&http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(tc.answer))})
		require.NoError(t, err, name)
		text, err := cfg.Lookups[tc.lookup].Format.Render(values, texttmpl.NoLookups{})
		require.NoError(t, err, name)
		assert.Equal(t, tc.want, text, name)
	}
}

func TestSlackPreset(t *testing.T) {
	auth := bearer(string(clientSecret))
	form := "application/x-www-form-urlencoded"
	checkPreset(t, "slack", []presetCase{
		{op: "slack.conversations.history", method: "POST", url: "https://slack.com/api/conversations.history", body: "channel=C1", contentType: form, auth: auth},
		{op: "slack.auth.test", method: "POST", url: "https://slack.com/api/auth.test", auth: auth},
		{op: "slack.chat.postMessage", method: "POST", url: "https://slack.com/api/chat.postMessage", body: `{"channel":"C1","text":"hi"}`, contentType: jsonType, auth: auth, want: waits, text: presetText{"Post to Slack", "C1", "hi"}},
		{op: "slack.oauth.v2.access", method: "POST", url: "https://slack.com/api/oauth.v2.access", body: "code=x", contentType: form, auth: auth, want: denied},
	})
}

func TestGrafanaPreset(t *testing.T) {
	auth := bearer(string(clientSecret))
	const host = "https://grafana.example.com"
	checkPreset(t, "grafana", []presetCase{
		{op: "grafana.apis.groups", method: "GET", url: host + "/apis", auth: auth},
		{op: "grafana.apis.list", method: "GET", url: host + "/apis/dashboard.grafana.app/v1/namespaces/default/dashboards", auth: auth},
		{op: "grafana.apis.get", method: "GET", url: host + "/apis/dashboard.grafana.app/v1/namespaces/default/dashboards/abc", auth: auth},
		{op: "grafana.apis.listClusterScoped", method: "GET", url: host + "/apis/iam.grafana.app/v0alpha1/whoami", auth: auth},
		{op: "grafana.search.hybrid", method: "POST", url: host + "/apis/search.grafana.app/v0alpha1/namespaces/default/global/search/hybrid", body: `{}`, contentType: jsonType, auth: auth},
		{op: "grafana.query.query", method: "POST", url: host + "/apis/query.grafana.app/v0alpha1/namespaces/default/query", body: `{}`, contentType: jsonType, auth: auth},
		{op: "grafana.ds.query", method: "POST", url: host + "/api/ds/query", body: `{"queries":[]}`, contentType: jsonType, auth: auth},
		{op: "grafana.datasources.resource", method: "GET", url: host + "/api/datasources/uid/prom/resources/api/v1/label/job/values", auth: auth},
		{op: "grafana.datasources.profileQuery", method: "POST", url: host + "/api/datasources/proxy/uid/pyro/querier.v1.QuerierService/SelectMergeStacktraces", body: `{}`, contentType: jsonType, auth: auth},
		{op: "grafana.annotations.tags", method: "GET", url: host + "/api/annotations/tags?limit=10", auth: auth},
		{op: "grafana.serviceAccounts.search", method: "GET", url: host + "/api/serviceaccounts/search?perpage=100&page=1", auth: auth},

		{op: "grafana.apis.create", method: "POST", url: host + "/apis/dashboard.grafana.app/v1/namespaces/default/dashboards", body: `{"metadata":{"name":"abc"}}`, contentType: jsonType, auth: auth, want: waits},
		{op: "grafana.apis.delete", method: "DELETE", url: host + "/apis/dashboard.grafana.app/v1/namespaces/default/dashboards/abc", auth: auth, want: waits},
		{op: "grafana.alerting.rulerSetGroup", method: "POST", url: host + "/api/ruler/grafana/api/v1/rules/ns", body: `{"name":"g"}`, contentType: jsonType, auth: auth, want: waits},
		{op: "grafana.annotations.create", method: "POST", url: host + "/api/annotations", body: `{"text":"deploy"}`, contentType: jsonType, auth: auth, want: waits},

		{op: "grafana.serviceAccounts.createToken", method: "POST", url: host + "/api/serviceaccounts/3/tokens", body: `{"name":"t"}`, contentType: jsonType, auth: auth, want: denied},
	})
}
