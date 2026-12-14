package cli

import (
	"bytes"
	"encoding/json"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/nikicat/secrets-dispatcher/internal/api"
	"github.com/nikicat/secrets-dispatcher/internal/approval"
	"github.com/nikicat/secrets-dispatcher/internal/procutil"
	"github.com/nikicat/secrets-dispatcher/internal/sender"
)

// Encodes the given value as the daemon does, and decodes it into a new T as
// cli does.
func decodeAsCLI[T any](t *testing.T, in any) T {
	t.Helper()
	raw, err := json.Marshal(in)
	require.NoError(t, err)
	var got T
	require.NoError(t, json.Unmarshal(raw, &got))
	return got
}

var (
	wireCreated  = time.Date(2026, 11, 21, 10, 0, 0, 0, time.UTC)
	wireExpires  = wireCreated.Add(5 * time.Minute)
	wireResolved = wireCreated.Add(time.Minute)
)

// Checks that the daemon's encoding of a request decodes with its data kept as
// JSON, as cli reads it, for each variant of requester.
func TestAPIWire(t *testing.T) {
	sign, err := approval.NewGPGSignInfo(approval.SignedObject("tree 0\nauthor Alice <a@x>\ncommitter Alice <a@x>\n\nfix: thing\n"), "repo", "KEY", approval.StagedChange{Files: []approval.RepoPath{"a.go"}})
	require.NoError(t, err)
	text := approval.TextForTest(sign)
	data, err := json.Marshal(sign)
	require.NoError(t, err)
	info := sender.Info{
		Sender:        new(sender.UniqueName(":1.42")),
		ConnectionPID: new(procutil.PID(42)),
		UID:           new(procutil.UID(1000)),
		Invoker:       &procutil.Invoker{Name: "git", PID: 42},
		SystemdUnit:   "app.service",
	}
	rule := approval.Rule{Action: approval.RuleApprove, Client: approval.Globs{approval.MustGlob("local")}, Process: &approval.ProcessMatcher{Invoker: approval.MustGlob("/usr/bin/git")},
		Operation: approval.Globs{approval.MustGlob("gpg.sign.commit")}, Params: map[approval.ParamName]approval.Globs{approval.ParamRepo: {approval.MustGlob("repo")}}}
	choices := []approval.Choice{approval.ApproveChoice(), approval.AddRuleChoice(rule), approval.DenyChoice()}

	for _, client := range []approval.ClientName{approval.ClientLocal, approval.ClientSSHAgent, "remote:laptop"} {
		requester := approval.SenderInfo{Info: info, Client: client}.Requester()
		apiRecord := api.RequestRecord{
			ID: "req-1", CreatedAt: wireCreated, Type: approval.RequestTypeGPGSign, Requester: requester,
			Action: text.Action, Target: text.Target, Description: text.Description, Data: sign, Choices: choices,
		}
		want := RequestRecord{
			ID: "req-1", CreatedAt: wireCreated, Type: "gpg_sign", Requester: requester,
			Action: text.Action, Target: text.Target, Description: text.Description, Data: data, Choices: choices,
		}
		t.Run(string(client), func(t *testing.T) {
			t.Run("pending", func(t *testing.T) {
				got := decodeAsCLI[pendingList](t, api.PendingListResponse{
					Requests: []api.PendingRequest{{Record: apiRecord, ExpiresAt: wireExpires}},
				})
				assert.Equal(t, pendingListOf(pendingEntry(want, wireExpires)), got)
			})

			t.Run("history", func(t *testing.T) {
				d := approval.Approval(approval.SurfaceWeb)
				got := decodeAsCLI[historyList](t, api.HistoryResponse{
					Entries: []api.HistoryEntry{{Request: apiRecord, Resolution: d.Resolution(), By: d.By(), ResolvedAt: wireResolved}},
				})
				assert.Equal(t, historyListOf(historyEntry(want, d, wireResolved)), got)
			})
		})
	}
}

// show --json prints a pending request as list --json prints each one.
func TestFormatEntry_PendingJSON(t *testing.T) {
	req := pendingEntry(RequestRecord{ID: "req-1", Type: "get_secret", CreatedAt: wireCreated}, wireExpires)

	var shown, listed bytes.Buffer
	require.NoError(t, JSONFormatter{W: &shown}.FormatEntry(req))
	require.NoError(t, JSONFormatter{W: &listed}.FormatPending([]PendingEntry{req}))

	var list []json.RawMessage
	require.NoError(t, json.Unmarshal(listed.Bytes(), &list))
	require.Len(t, list, 1)
	assert.JSONEq(t, string(list[0]), shown.String())
}
