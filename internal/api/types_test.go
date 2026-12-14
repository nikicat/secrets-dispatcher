package api

import (
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/nikicat/secrets-dispatcher/internal/approval"
)

// The web UI reads a remote requester's name as its client name.
func TestPendingRequestRemoteRequesterWireFormat(t *testing.T) {
	sender := approval.SenderInfo{Client: approval.ClientName(approval.RemoteName("laptop").Client())}
	data, err := json.Marshal(PendingRequest{Requester: sender.Requester()})
	require.NoError(t, err)
	var wire struct {
		Requester map[string]any `json:"requester"`
	}
	require.NoError(t, json.Unmarshal(data, &wire))
	assert.Equal(t, "remote", wire.Requester["type"])
	assert.Equal(t, "remote:laptop", wire.Requester["name"])
}
