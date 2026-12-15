package api

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/nikicat/secrets-dispatcher/internal/apiclient"
	"github.com/nikicat/secrets-dispatcher/internal/approval"
	"github.com/nikicat/secrets-dispatcher/internal/dbus"
	"github.com/nikicat/secrets-dispatcher/internal/procutil"
	"github.com/nikicat/secrets-dispatcher/internal/proxy"
	"github.com/nikicat/secrets-dispatcher/internal/sender"
	"github.com/nikicat/secrets-dispatcher/internal/testutil/webgolden"
)

// Types every message the API sends against web/src/lib/types.ts.
func TestWebWireGolden(t *testing.T) {
	webgolden.Check(t, "wire-golden.ts", goldenValues())
}

// Returns every API message, with the requests of each type and the senders,
// rules and clients of each shape.
func goldenValues() []webgolden.Value {
	at := time.Date(2026, 11, 21, 12, 0, 0, 0, time.UTC)
	item := approval.ItemInCollectionForTest("login", "1")
	item.Label = "Token"
	item.Attributes = dbus.Attributes{"service": "github.com"}

	local := approval.SenderInfo{
		Client:        approval.ClientLocal,
		Sender:        new(sender.UniqueName(":1.42")),
		ConnectionPID: new(procutil.PID(4242)),
		UID:           new(procutil.UID(1000)),
		Invoker:       &procutil.Invoker{Name: "gh", PID: 4242},
		SystemdUnit:   "app-gh.scope",
		ProcessChain: []procutil.Process{{
			Name: "gh", PID: 4242, Exe: new(procutil.Path("/usr/bin/gh")),
			Args: []string{"gh", "auth", "token"}, CWD: new(procutil.Path("/home/alice")),
		}},
	}
	sshAgent := local
	sshAgent.Client = approval.ClientSSHAgent
	remote := approval.SenderInfo{Client: "laptop", ConnectionPID: new(procutil.PID(7))}

	payloads := []approval.Payload{
		approval.GetSecretPayload{Objects: approval.SecretObjects{item}},
		approval.UnlockPayload{Objects: approval.SecretObjects{item}},
		approval.WritePayload{Object: item},
		approval.DeletePayload{Object: item},
		approval.SearchPayload{Attributes: dbus.Attributes{"service": "github.com"}},
		approval.SSHSignPayload{Fingerprint: "SHA256:abc", Comment: "alice@laptop", Destination: "github.com"},
		approval.SignInfoForTest("repo", approval.SignedObject("tree 4b825dc642cb6eb9a060e54bf8d69288fbee4904\nparent 8754a964a0ce1b6c5f7a88202174955bdcd58a98\nauthor Alice <a@x> 1700000000 +0000\ncommitter Bob <b@x> 1700000001 +0000\n\nfix: thing\n"), approval.StagedChange{Files: []approval.RepoPath{"a.go"}, Stat: approval.DiffStat{Insertions: 3, Deletions: 1}}),
		approval.SignInfoForTest("repo", approval.SignedObject("object 8754a964a0ce1b6c5f7a88202174955bdcd58a98\ntype commit\ntag v1.0.0\ntagger Alice <a@x> 1700000000 +0000\n\nRelease v1.0.0\n"), approval.StagedChange{}),
		approval.SignInfoForTest("repo", approval.SignedObject("certificate version 0.1\npusher Alice <a@x> 1700000000 +0000\npushee https://example.com/repo.git\nnonce 1700000000-abc\n\n0000000000000000000000000000000000000000 8754a964a0ce1b6c5f7a88202174955bdcd58a98 refs/heads/main\n"), approval.StagedChange{}),
		approval.HTTPRequestPayload{
			Op: "slack.chat.postMessage", Shown: approval.ShownFields{{Path: "channel", Value: []byte(`"C1"`)}, {Path: "text", Value: []byte(`"hi"`)}},
			Method: "POST", URL: approval.HTTPURLForTest("https://slack.com/api/chat.postMessage"),
			Action: approval.NewAction("Post to Slack"), Target: approval.NewTargetName("C1"), Description: approval.DescriptionOf("hi"),
		},
		approval.HTTPRequestPayload{
			Op: "github.git.push",
			Parameters: approval.Params{
				{Name: "owner", Values: []string{"alice"}}, {Name: "repo", Values: []string{"repo"}}, {Name: approval.ParamRef, Values: []string{"refs/heads/main"}},
			},
			Shown:  approval.ShownFields{{Path: "ref updates", Value: []byte(`[{"ref":"refs/heads/main","old":"0000000000000000000000000000000000000000","new":"8754a964a0ce1b6c5f7a88202174955bdcd58a98"}]`)}},
			Method: "POST", URL: approval.HTTPURLForTest("https://github.com/alice/repo.git/git-receive-pack"),
		},
	}
	senders := []approval.SenderInfo{local, sshAgent, remote}

	var requests []PendingRequest
	var history []HistoryEntry
	var first *approval.Request
	for i, p := range payloads {
		req := approval.WithTextForTest(&approval.Request{
			ID:         approval.RequestID(fmt.Sprintf("req-%d", i)),
			CreatedAt:  at,
			Payload:    p,
			SenderInfo: senders[i%len(senders)],
		})
		if first == nil {
			first = req
		}
		requests = append(requests, convertPending(approval.Pending{Request: req, ExpiresAt: at.Add(time.Minute)}))
		history = append(history, convertHistoryEntry(approval.HistoryEntry{Request: req, Decision: approval.Approval(approval.SessionName("phone")), ResolvedAt: at}))
	}

	configRules := []approval.ConfigRule{
		approval.ConfigRule{
			Name: "gh-token", Action: approval.RuleApprove, Operation: approval.MustGlobs("secret.read"),
			Process: &approval.ProcessMatcher{
				Exe: approval.MustGlob("/usr/bin/gh"), Name: approval.MustGlob("gh"), Args: approval.MustGlob("gh auth *"),
				CWD: approval.MustGlob("/home/*"), Unit: approval.MustGlob("app-*.scope"),
			},
			Params: map[approval.ParamName]approval.Globs{
				approval.ParamCollection: approval.MustGlobs("login"), approval.ParamLabel: approval.MustGlobs("Token"), "attributes.service": approval.MustGlobs("github.com"),
			},
		}.Resolve(),
		approval.ConfigRule{Action: approval.RuleDeny, Operation: approval.MustGlobs("secret.search"), Params: map[approval.ParamName]approval.Globs{"attributes.xdg:schema": approval.MustGlobs("chrome*")}}.Resolve(),
		approval.ConfigRule{
			Action: approval.RuleApprove, Client: approval.MustGlobs("remote:*"), Operation: approval.MustGlobs("github.git.push"),
			Params: map[approval.ParamName]approval.Globs{"owner": approval.MustGlobs("alice"), approval.ParamRef: approval.MustGlobs("refs/heads/main", "refs/heads/dev")},
		}.Resolve(),
		approval.ConfigRule{Action: approval.RuleDeny}.Resolve(),
	}
	madeRule := approval.MadeRule{
		ID: "rule-0", ExpiresAt: at, Action: approval.RuleApprove, Client: approval.MustGlobs("local"), Process: &approval.ProcessMatcher{Invoker: approval.MustGlob("/usr/bin/ssh")},
		Operation: approval.MustGlobs("ssh.sign"), Params: map[approval.ParamName]approval.Globs{approval.ParamKey: approval.MustGlobs("SHA256:abc"), approval.ParamHost: approval.MustGlobs("github.com")},
	}
	clients := []proxy.ClientInfo{proxy.SessionBusClient(approval.ClientLocal), proxy.SocketClient("laptop", "/run/laptop.sock")}

	values := []webgolden.Value{
		{Name: "status", TSType: "StatusResponse", Value: StatusResponse{Running: true, Clients: clients, PendingCount: len(requests), HTTPSURL: "https://phone.example.ts.net:8443", VAPIDPublicKey: "BPushKey"}},
		{Name: "pendingList", TSType: "PendingListResponse", Value: PendingListResponse{Requests: requests}},
		{Name: "actionResponse", TSType: "ActionResponse", Value: ActionResponse{Status: ActionApproved}},
		{Name: "errorResponse", TSType: "ErrorResponse", Value: apiclient.ErrorResponse{Error: "request not found or expired"}},
		{Name: "snapshot", TSType: "WSMessage", Value: WSMessage{snapshotMsg{
			Version: "v1", Requests: requests, Clients: clients, History: history,
			ConfigRules: configRules, MadeRules: []approval.MadeRule{madeRule},
			NotificationDelayMS: 500,
		}}},
		{Name: "requestCreated", TSType: "WSMessage", Value: WSMessage{requestCreatedMsg{requests[0]}}},
		{Name: "historyEntry", TSType: "WSMessage", Value: WSMessage{historyEntryMsg{history[0]}}},
		{Name: "ruleAdded", TSType: "WSMessage", Value: WSMessage{ruleAddedMsg{madeRule}}},
		{Name: "ruleRemoved", TSType: "WSMessage", Value: WSMessage{ruleRemovedMsg{ID: madeRule.ID}}},
		{Name: "clientConnected", TSType: "WSMessage", Value: WSMessage{clientConnectedMsg{clients[1]}}},
		{Name: "clientDisconnected", TSType: "WSMessage", Value: WSMessage{clientDisconnectedMsg{clients[1]}}},
	}
	refused := approval.WithTextForTest(&approval.Request{ID: "req-refused", CreatedAt: at, SenderInfo: remote, Payload: approval.HTTPRequestPayload{
		Method: "GET", URL: approval.HTTPURLForTest("https://api.github.com/user"),
		Action: approval.NewAction("GET"), Target: approval.NewTargetName("https://api.github.com/user"),
		Draft: &approval.HTTPDraft{
			API:       "github",
			Operation: "- name: TODO\n  request:\n    host: api.github.com\n    method: GET\n    path: /user\n",
			Rule:      "- action: approve\n  client:\n    - remote:laptop\n  operation:\n    - github.TODO\n",
		},
	}})
	values = append(values, webgolden.Value{Name: "historyEntryRefused", TSType: "WSMessage", Value: WSMessage{historyEntryMsg{
		convertHistoryEntry(approval.HistoryEntry{Request: refused, Decision: approval.DecisionNoOperationForTest, ResolvedAt: at}),
	}}})
	end := approval.HistoryEntry{Request: first, ResolvedAt: at}
	for _, d := range []approval.Decision{approval.Approval(approval.SessionName("phone")), approval.DecisionExpiredForTest, approval.DecisionCancelled} {
		end.Decision = d
		res := d.Resolution()
		values = append(values, webgolden.Value{Name: "request" + strings.ToUpper(string(res[0])) + string(res[1:]), TSType: "WSMessage", Value: endedMessages(end)[0]})
	}
	return values
}
