package approval

import (
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/nikicat/secrets-dispatcher/internal/procutil"
	"github.com/nikicat/secrets-dispatcher/internal/sender"
)

func TestSenderInfoRequester(t *testing.T) {
	info := sender.Info{ConnectionPID: new(procutil.PID(42)), UID: new(procutil.UID(1000)), Invoker: &procutil.Invoker{Name: "gh", PID: 42}, SystemdUnit: "app.service"}
	tests := []struct {
		client ClientName
		want   any
		name   string
		json   string
	}{
		{ClientLocal, ProcessRequester{info}, "gh", `{"type":"process","name":"gh","connection_pid":42,"uid":1000,"invoker":{"name":"gh","pid":42},"systemd_unit":"app.service"}`},
		{ClientSSHAgent, SSHAgentRequester{info}, "gh", `{"type":"ssh_agent","name":"gh","connection_pid":42,"uid":1000,"invoker":{"name":"gh","pid":42},"systemd_unit":"app.service"}`},
		{"remote:laptop", RemoteRequester{Client: "remote:laptop", Info: info}, "remote:laptop", `{"type":"remote","name":"remote:laptop","connection_pid":42,"uid":1000,"invoker":{"name":"gh","pid":42},"systemd_unit":"app.service"}`},
	}
	for _, tt := range tests {
		t.Run(string(tt.client), func(t *testing.T) {
			sent := SenderInfo{Info: info, Client: tt.client}
			r := sent.Requester()
			assert.Equal(t, tt.want, r.Variant())
			assert.Equal(t, tt.name, r.Name())
			assert.Equal(t, sent, r.SenderInfo())

			data, err := json.Marshal(r)
			require.NoError(t, err)
			assert.JSONEq(t, tt.json, string(data))
			var decoded Requester
			require.NoError(t, json.Unmarshal(data, &decoded))
			assert.Equal(t, r, decoded)
		})
	}
}

// A client that the daemon could not identify is a process that nothing is
// known about, and comes back as ClientLocal.
func TestSenderInfoRequester_Unknown(t *testing.T) {
	r := SenderInfo{Client: ClientUnknown}.Requester()
	assert.Equal(t, ProcessRequester{}, r.Variant())
	assert.Equal(t, SenderInfo{Client: ClientLocal}, r.SenderInfo())
	assert.Equal(t, Requester{}.SenderInfo(), r.SenderInfo())
}

// A requester of a kind that a newer daemon sends keeps its kind, its name and
// its sender's fields, and encodes back as it was sent.
func TestRequesterUnmarshal_UnknownType(t *testing.T) {
	const sent = `{"type":"robot","name":"r2","connection_pid":7}`
	var r Requester
	require.NoError(t, json.Unmarshal([]byte(sent), &r))
	assert.Equal(t, RequesterKind("robot"), r.Kind())
	assert.Equal(t, "r2", r.Name())
	assert.Equal(t, new(procutil.PID(7)), r.Info().ConnectionPID)
	again, err := json.Marshal(r)
	require.NoError(t, err)
	assert.JSONEq(t, sent, string(again))
}
