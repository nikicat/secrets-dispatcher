package api

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/nikicat/secrets-dispatcher/internal/approval"
	"github.com/nikicat/secrets-dispatcher/internal/proxy"
)

var goldenTime = time.Date(2026, 11, 21, 12, 0, 0, 0, time.UTC)

// Returns a get_secret request from the client laptop, created at goldenTime.
func goldenRequest() *approval.Request {
	item := approval.ItemInCollectionForTest("default", "1")
	item.Label = "Token"
	return &approval.Request{
		ID:         "req-1",
		Payload:    approval.GetSecretPayload{Objects: approval.SecretObjects{item}},
		CreatedAt:  goldenTime,
		SenderInfo: approval.SenderInfo{Client: "laptop"},
	}
}

// Returns the messages that tell the WebSocket peer the golden request ended
// as d decides it.
func goldenEnd(d approval.Decision) []WSMessage {
	return endedMessages(approval.HistoryEntry{Request: goldenRequest(), Decision: d, ResolvedAt: goldenTime})
}

// Pins the JSON of every WebSocket message type, which the web UI and the
// gpgsign thin client decode.
func TestWSMessage_JSON(t *testing.T) {
	pending := approval.Pending{Request: goldenRequest(), ExpiresAt: goldenTime.Add(time.Minute)}
	entry := convertHistoryEntry(approval.HistoryEntry{Request: goldenRequest(), Decision: approval.Approval(approval.SurfaceWeb), ResolvedAt: goldenTime})
	rule := approval.MadeRule{ID: "rule-1", ExpiresAt: goldenTime, Action: approval.RuleApprove, Client: approval.MustGlob("local"), Process: &approval.ProcessMatcher{Invoker: approval.MustGlob("/usr/bin/gh")},
		Operation: approval.Globs{approval.MustGlob("secret.read")}, Params: map[approval.ParamName]approval.Globs{approval.ParamCollection: {approval.MustGlob("default")}}}
	client := proxy.SocketClient("laptop", "/run/laptop.sock")
	signed := goldenRequest()
	signed.Payload = approval.CommitSignInfoForTest("repo", "fix")
	signedEnd := endedMessages(approval.HistoryEntry{Request: signed, Decision: approval.DecisionTrustedSigner, ResolvedAt: goldenTime}.
		WithGPGOutputForTest(approval.GPGRan{Signature: []byte("SIG"), Status: []byte("[GNUPG:] SIG_CREATED")}))

	const (
		// The golden request's object without its closing brace.
		recordJSON  = `{"id":"req-1","created_at":"2026-11-21T12:00:00Z","type":"get_secret","requester":{"type":"remote","name":"laptop"},"summary":"Token","description":"Collection: default","data":{"objects":[{"path":"/org/freedesktop/secrets/collection/default/1","collection":"default","label":"Token"}]},"choices":[{"id":"approve"},{"id":"deny"}]`
		pendingJSON = recordJSON + `,"expires_at":"2026-11-21T12:01:00Z"}`
		entryJSON   = `{"request":` + recordJSON + `},"resolution":"approved","resolved_at":"2026-11-21T12:00:00Z","by":{"kind":"user","surface":"web"}}`
		ruleJSON    = `{"id":"rule-1","action":"approve","client":"local","process":{"invoker":"/usr/bin/gh"},"operation":["secret.read"],"params":{"collection":["default"]},"expires_at":"2026-11-21T12:00:00Z"}`
		clientJSON  = `{"name":"laptop","transport":"socket","socket_path":"/run/laptop.sock"}`
	)
	tests := []struct {
		name string
		msg  WSMessage
		want string
	}{
		{
			name: "snapshot",
			msg: WSMessage{snapshotMsg{
				Version: "v1", Requests: []PendingRequest{convertPending(pending)}, Clients: []proxy.ClientInfo{client},
				History: []HistoryEntry{entry}, ConfigRules: []approval.ConfigRule{
					approval.ConfigRule{Name: "approve-local", Action: approval.RuleApprove}.Resolve(),
					approval.ConfigRule{Action: approval.RuleDeny}.Resolve(),
				},
				MadeRules:                  []approval.MadeRule{rule},
				TrustedSigners:             []approval.TrustedSigner{},
				AutoApproveDurationSeconds: 120, NotificationDelayMS: 500,
			}},
			want: `{"type":"snapshot","version":"v1","requests":[` + pendingJSON + `],"clients":[` + clientJSON + `],"history":[` + entryJSON + `],"config_rules":[{"name":"approve-local","action":"approve","client":"local"},{"action":"deny","client":"*"}],"made_rules":[` + ruleJSON + `],"trusted_signers":[],"auto_approve_duration_seconds":120,"notification_delay_ms":500}`,
		},
		{
			name: "request_created",
			msg:  WSMessage{requestCreatedMsg{convertPending(pending)}},
			want: `{"type":"request_created","request":` + pendingJSON + `}`,
		},
		{
			name: "request_resolved",
			msg:  goldenEnd(approval.Denial(approval.SurfaceWeb))[0],
			want: `{"type":"request_resolved","id":"req-1","result":"denied"}`,
		},
		{
			name: "request_resolved with a signature",
			msg:  signedEnd[0],
			want: `{"type":"request_resolved","id":"req-1","result":"approved","signature":"U0lH","gpg_status":"W0dOVVBHOl0gU0lHX0NSRUFURUQ=","exit_code":0}`,
		},
		{
			name: "request_expired",
			msg:  goldenEnd(approval.DecisionForTest("expired", `{"kind":"ended","name":"expiry"}`))[0],
			want: `{"type":"request_expired","id":"req-1","result":"expired"}`,
		},
		{
			name: "request_cancelled",
			msg:  goldenEnd(approval.DecisionCancelled)[0],
			want: `{"type":"request_cancelled","id":"req-1","result":"cancelled"}`,
		},
		{
			name: "history_entry",
			msg:  goldenEnd(approval.Approval(approval.SurfaceWeb))[1],
			want: `{"type":"history_entry","history_entry":` + entryJSON + `}`,
		},
		{
			name: "rule_added",
			msg:  WSMessage{ruleAddedMsg{rule}},
			want: `{"type":"rule_added","rule":` + ruleJSON + `}`,
		},
		{
			name: "rule_removed",
			msg:  WSMessage{ruleRemovedMsg{ID: rule.ID}},
			want: `{"type":"rule_removed","id":"rule-1"}`,
		},
		{
			name: "client_connected",
			msg:  WSMessage{clientConnectedMsg{client}},
			want: `{"type":"client_connected","client":` + clientJSON + `}`,
		},
		{
			name: "client_disconnected",
			msg:  WSMessage{clientDisconnectedMsg{client}},
			want: `{"type":"client_disconnected","client":` + clientJSON + `}`,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := json.Marshal(tt.msg)
			require.NoError(t, err)
			assert.Equal(t, tt.want, string(got))
		})
	}
}

// A request settled at once without gpg output sends only its History entry.
func TestEndedMessages_HistoryEntryOnly(t *testing.T) {
	for _, d := range []approval.Decision{
		approval.DecisionForTest("ignored", `{"kind":"settled","name":"chrome_dummy"}`),
		approval.DecisionForTest("approved", `{"kind":"settled","name":"no_secret"}`),
		approval.DecisionForTest("denied", `{"kind":"rule","rule":"deny-all"}`),
	} {
		msgs := goldenEnd(d)
		require.Len(t, msgs, 1, d.By())
		assert.IsType(t, historyEntryMsg{}, msgs[0].payload, d.By())
	}
}
