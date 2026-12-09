package api

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/nikicat/secrets-dispatcher/internal/approval"
	dbustypes "github.com/nikicat/secrets-dispatcher/internal/dbus"
)

// The web UI reads a remote requester's name as its client name.
func TestPendingRequestRemoteRequesterWireFormat(t *testing.T) {
	sender := approval.SenderInfo{Client: approval.RemoteName("laptop").Client()}
	data, err := json.Marshal(PendingRequest{Requester: sender.Requester()})
	require.NoError(t, err)
	var wire struct {
		Requester map[string]any `json:"requester"`
	}
	require.NoError(t, json.Unmarshal(data, &wire))
	assert.Equal(t, "remote", wire.Requester["type"])
	assert.Equal(t, "remote:laptop", wire.Requester["name"])
}

func TestHistoryEntryRoundTrip(t *testing.T) {
	sender := approval.RemoteSenderForTest("gh")
	item := approval.ItemInCollectionForTest("default", "i1")
	item.Label = "Token"
	item.Attributes = dbustypes.Attributes{"service": "gh"}
	for _, info := range []approval.RequestInfo{
		{Payload: approval.GetSecretPayload{Objects: approval.SecretObjects{item}}, SenderInfo: sender},
		{Payload: approval.WritePayload{Object: item}, SenderInfo: sender},
		{Payload: approval.DeletePayload{Object: item}, SenderInfo: sender},
		{Payload: approval.UnlockPayload{Objects: approval.SecretObjects{item}}, SenderInfo: sender},
		{Payload: approval.SSHSignPayload{Fingerprint: "SHA256:a", Comment: "me", Destination: "host"}, SenderInfo: sender},
		{Payload: approval.SearchPayload{Attributes: dbustypes.Attributes{"service": "gh"}}, SenderInfo: sender},
		approval.CommitSignRequestForTest(sender, "repo", "a.go"),
		{Payload: approval.HTTPRequestPayload{
			Op: "github.issues.comment", Parameters: approval.Params{{Name: "owner", Values: []string{"alice"}}},
			Shown: approval.ShownFields{{Path: "body", Value: []byte(`"hi"`)}}, Method: "POST", URL: approval.HTTPURLForTest("https://api.github.com/repos/alice/x/issues/1/comments"),
		}, SenderInfo: sender},
	} {
		t.Run(string(info.Type()), func(t *testing.T) {
			entry := approval.HistoryEntry{
				Request:    &approval.Request{ID: "id", RequestInfo: info, CreatedAt: time.Unix(1, 0)},
				Resolution: approval.ResolutionApproved,
				ResolvedAt: time.Unix(2, 0),
				Rule:       "gh-reads",
			}
			assert.Equal(t, entry, entryOf(convertHistoryEntry(entry)))
		})
	}
}
