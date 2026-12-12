package proxy

import (
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/nikicat/secrets-dispatcher/internal/approval"
	"github.com/nikicat/secrets-dispatcher/internal/dbus"
	"github.com/nikicat/secrets-dispatcher/internal/procutil"
	"github.com/nikicat/secrets-dispatcher/internal/sender"
)

// Counts its slow-upstream notifications and their dismissals.
type mockNotifier struct {
	notifyCalls  int
	dismissCalls int
	lastRequest  *approval.Request
}

func (m *mockNotifier) NotifySlowUpstream(req *approval.Request) func() {
	m.notifyCalls++
	m.lastRequest = req
	return func() { m.dismissCalls++ }
}

const threshold = 50 * time.Millisecond

func instantCall() *dbus.Call { return &dbus.Call{} }

func slowCall() *dbus.Call {
	time.Sleep(3 * threshold)
	return &dbus.Call{}
}

func notifierFor(n *mockNotifier) SlowCallNotifier {
	return SlowCallNotifier{Notifier: n, Threshold: threshold}
}

func TestSlowCallNotifierRun_FastCall(t *testing.T) {
	notifier := &mockNotifier{}
	ctx := requestCall{req: approval.RequestForTest(approval.RequestInfo{Payload: approval.GetSecretPayload{Objects: approval.SecretObjects{{Label: "test-secret"}}}})}

	call := notifierFor(notifier).Run(ctx, instantCall)

	require.NotNil(t, call)
	assert.Equal(t, 0, notifier.notifyCalls, "notify calls for fast call")
	assert.Equal(t, 0, notifier.dismissCalls, "dismiss calls for fast call")
}

func TestSlowCallNotifierRun_SlowCall(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		notifier := &mockNotifier{}
		ctx := requestCall{req: approval.RequestForTest(approval.RequestInfo{Payload: approval.GetSecretPayload{Objects: approval.SecretObjects{{Label: "my-password"}}}, SenderInfo: approval.SenderInfo{Info: sender.Info{ConnectionPID: new(procutil.PID(1234))}}})}

		call := notifierFor(notifier).Run(ctx, slowCall)

		require.NotNil(t, call)
		assert.Equal(t, 1, notifier.notifyCalls, "notify calls for slow call")
		assert.Equal(t, 1, notifier.dismissCalls, "dismiss calls after slow call completes")
		assert.Equal(t, "my-password", notifier.lastRequest.Text.Target.String())
		assert.Equal(t, approval.RequestTypeGetSecret, notifier.lastRequest.Type())
		assert.Equal(t, new(procutil.PID(1234)), notifier.lastRequest.SenderInfo.ConnectionPID)
	})
}

func TestSlowCallNotifierRun_NilNotifier(t *testing.T) {
	call := SlowCallNotifier{Threshold: threshold}.Run(requestCall{}, instantCall)
	require.NotNil(t, call, "call with nil notifier")
}

func TestSlowCallNotifierRun_ZeroThreshold(t *testing.T) {
	notifier := &mockNotifier{}
	call := SlowCallNotifier{Notifier: notifier}.Run(requestCall{}, instantCall)
	require.NotNil(t, call, "call with zero threshold")
	assert.Equal(t, 0, notifier.notifyCalls, "notify calls with zero threshold")
}

func TestSlowCallNotifierRun_LazyResolution(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		resolved := false
		notifier := &mockNotifier{}
		ctx := SenderCall(func() approval.SenderInfo {
			resolved = true
			return approval.SenderInfo{
				ConnectionPID: new(procutil.PID(5678)),
				ProcessChain: []procutil.Process{
					{Name: "git", PID: 5678},
					{Name: "zsh", PID: 1000},
				},
			}
		})

		notifierFor(notifier).Run(ctx, instantCall)
		require.False(t, resolved, "sender should not be resolved on fast path")

		notifierFor(notifier).Run(ctx, slowCall)
		require.True(t, resolved, "sender should be resolved on slow path")

		assert.Equal(t, new(procutil.PID(5678)), notifier.lastRequest.SenderInfo.ConnectionPID)
		assert.Len(t, notifier.lastRequest.SenderInfo.ProcessChain, 2)
	})
}

func TestSlowCallNotifierRun_Always(t *testing.T) {
	tests := []struct {
		name      string
		always    bool
		prompted  bool
		wantCalls int
	}{
		{"default, unprompted", false, false, 1},
		{"default, prompted", false, true, 0},
		{"always, unprompted", true, false, 1},
		{"always, prompted", true, true, 1},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				notifier := &mockNotifier{}
				slow := notifierFor(notifier)
				slow.Always = tc.always
				slow.Run(requestCall{wasPrompted: tc.prompted}, slowCall)
				assert.Equal(t, tc.wantCalls, notifier.notifyCalls, "notify calls")
			})
		})
	}
}
