package notification

import (
	"testing"

	"github.com/nikicat/secrets-dispatcher/internal/approval"
	"github.com/nikicat/secrets-dispatcher/internal/procutil"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestSlowUpstreamNotifier_NotifiesAndDismisses(t *testing.T) {
	mock := &mockNotifier{}
	n := NewSlowUpstreamNotifier(mock)

	dismiss := n.NotifySlowUpstream(*approval.RequestForTest(approval.RequestInfo{Payload: approval.GetSecretPayload{Objects: approval.SecretObjects{{Label: "my-secret", Path: "/test/item"}}}}))

	assert.Equal(t, Message{Summary: "Waiting for keyring unlock", Body: "my-secret", Icon: "dialog-password"}, mock.onlyNotify(t))

	dismiss()

	require.Equal(t, 1, mock.closeCount())
	assert.Equal(t, mock.nextID, mock.lastClosed())
}

func TestSlowUpstreamTitle(t *testing.T) {
	tests := []struct {
		reqType approval.RequestType
		want    string
	}{
		{approval.RequestTypeGPGSign, "Signing commit"},
		{approval.RequestTypeSSHSign, "SSH key signing"},
		{approval.RequestTypeSearch, "Searching keyring"},
		{approval.RequestTypeUnlock, "Unlocking keyring"},
		{approval.RequestTypeGetSecret, "Waiting for keyring unlock"},
	}
	assert.Equal(t, "Waiting for keyring unlock", slowUpstreamTitle(nil), "a call that serves no request")
	for _, tt := range tests {
		t.Run(string(tt.reqType), func(t *testing.T) {
			assert.Equal(t, tt.want, slowUpstreamTitle(approval.PayloadForTest(tt.reqType)))
		})
	}
}

func TestFormatSlowUpstreamBody(t *testing.T) {
	chain := func(names ...procutil.ProcessName) approval.SenderInfo {
		procs := make([]procutil.Process, len(names))
		for i, name := range names {
			procs[i] = procutil.Process{Name: name, PID: procutil.PID(1000 + i)}
		}
		return approval.SenderInfo{ProcessChain: procs}
	}
	tests := []struct {
		name string
		req  approval.RequestInfo
		want string
	}{
		{
			name: "single item",
			req:  approval.RequestInfo{Payload: approval.GetSecretPayload{Objects: approval.SecretObjects{{Label: "my-secret", Path: "/test/item"}}}},
			want: "my-secret",
		},
		{
			name: "several items",
			req:  approval.RequestInfo{Payload: approval.GetSecretPayload{Objects: approval.SecretObjects{{Label: "secret-a"}, {Label: "secret-b"}, {Label: "secret-c"}}}},
			want: "3 items",
		},
		{
			name: "a call that serves no request",
			req:  approval.RequestInfo{},
			want: "",
		},
		{
			name: "path when the label is missing",
			req:  approval.RequestInfo{Payload: approval.GetSecretPayload{Objects: approval.SecretObjects{{Path: "/org/freedesktop/secrets/collection/Login"}}}},
			want: "/org/freedesktop/secrets/collection/Login",
		},
		{
			name: "count for several items, one unlabelled",
			req: approval.RequestInfo{Payload: approval.GetSecretPayload{Objects: approval.SecretObjects{
				{Label: "Login", Path: "/org/freedesktop/secrets/collection/Login"},
				{Path: "/org/freedesktop/secrets/collection/Other"},
			}}},
			want: "2 items",
		},
		{
			name: "item and process chain",
			req:  approval.RequestInfo{Payload: approval.GetSecretPayload{Objects: approval.SecretObjects{{Label: "my-password"}}}, SenderInfo: chain("git", "zsh", "claude")},
			want: "my-password\ngit ← zsh ← claude",
		},
		{
			name: "gpg sign item and process chain",
			req:  approval.RequestInfo{Payload: approval.CommitSignInfoForTest("my-repo", "fix bug"), SenderInfo: chain("git", "zsh")},
			want: "my-repo\ngit ← zsh",
		},
		{
			name: "process chain only",
			req:  approval.RequestInfo{SenderInfo: chain("secret-tool")},
			want: "secret-tool",
		},
		{
			name: "escaped markup",
			req:  approval.RequestInfo{Payload: approval.GetSecretPayload{Objects: approval.SecretObjects{{Label: "<b>&"}}}, SenderInfo: chain("git<", "zsh")},
			want: "&lt;b&gt;&amp;\ngit&lt; ← zsh",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, formatSlowUpstreamBody(*approval.RequestForTest(tt.req)))
		})
	}
}
