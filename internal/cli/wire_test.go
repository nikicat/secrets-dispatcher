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

// Checks that each field cli declares decodes from the daemon's encoding of a
// request, for each variant of requester.
func TestAPIWire(t *testing.T) {
	sign, err := approval.NewGPGSignInfo(approval.SignedObject("tree 0\nauthor Alice <a@x>\ncommitter Alice <a@x>\n\nfix: thing\n"), "repo", "KEY", approval.ListedFiles{"a.go"})
	require.NoError(t, err)
	data, err := json.Marshal(sign)
	require.NoError(t, err)
	info := sender.Info{
		Sender:        new(sender.UniqueName(":1.42")),
		ConnectionPID: new(procutil.PID(42)),
		UID:           new(procutil.UID(1000)),
		Invoker:       &procutil.Invoker{Name: "git", PID: 42},
		SystemdUnit:   "app.service",
	}
	scope := approval.AutoApproveScope{InvokerExe: "/usr/bin/git", RequestType: approval.RequestTypeGPGSign, Payload: approval.GPGSignScope{}}
	choices := []approval.Choice{approval.ApproveChoice(), approval.AutoApproveChoice(scope), approval.DenyChoice()}

	for _, client := range []approval.ClientName{approval.ClientLocal, approval.ClientSSHAgent, "remote:laptop"} {
		requester := approval.SenderInfo{Info: info, Client: client}.Requester()
		apiRecord := api.RequestRecord{
			ID: "req-1", CreatedAt: wireCreated, Type: approval.RequestTypeGPGSign, Requester: requester,
			Summary: sign.Summary(), Description: sign.Description(), Data: sign, Choices: choices,
		}
		want := RequestRecord{
			ID: "req-1", CreatedAt: wireCreated, Type: "gpg_sign", Requester: requester,
			Summary: sign.Summary(), Description: sign.Description(), Data: data, Choices: choices,
		}
		t.Run(string(client), func(t *testing.T) {
			t.Run("pending", func(t *testing.T) {
				got := decodeAsCLI[PendingResponse](t, api.PendingListResponse{
					Requests: []api.PendingRequest{{RequestRecord: apiRecord, ExpiresAt: wireExpires}},
				})
				assert.Equal(t, PendingResponse{Requests: []PendingEntry{{Request: want, ExpiresAt: wireExpires}}}, got)
			})

			t.Run("history", func(t *testing.T) {
				got := decodeAsCLI[HistoryResponse](t, api.HistoryResponse{
					Entries: []api.HistoryEntry{{Request: apiRecord, Resolution: approval.ResolutionApproved, ResolvedAt: wireResolved}},
				})
				assert.Equal(t, HistoryResponse{Entries: []HistoryEntry{{Request: want, Resolution: "approved", ResolvedAt: wireResolved}}}, got)
			})
		})
	}
}

// show --json prints a pending request as list --json prints each one.
func TestFormatEntry_PendingJSON(t *testing.T) {
	req := PendingEntry{Request: RequestRecord{ID: "req-1", Type: "get_secret", CreatedAt: wireCreated}, ExpiresAt: wireExpires}

	var shown, listed bytes.Buffer
	require.NoError(t, NewFormatter(&shown, true).FormatEntry(req))
	require.NoError(t, NewFormatter(&listed, true).FormatPending([]PendingEntry{req}))

	var list []json.RawMessage
	require.NoError(t, json.Unmarshal(listed.Bytes(), &list))
	require.Len(t, list, 1)
	assert.JSONEq(t, string(list[0]), shown.String())
}
