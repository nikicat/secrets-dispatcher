package approval

import (
	"context"
	"testing"
	"testing/synctest"

	"github.com/nikicat/secrets-dispatcher/internal/sender"
	"github.com/stretchr/testify/require"
)

var ghSender = LocalSenderForTest("gh", "/usr/bin/gh")

// Returns a manager made as NewManagerForTest makes it, and a testObserver
// subscribed to it.
func newObservedManager(cfg ManagerConfig) (*Manager, *testObserver) {
	mgr := NewManagerForTest(cfg)
	obs := &testObserver{}
	mgr.Subscribe(obs)
	return mgr, obs
}

// Returns a get-secret request for one item.
func getSecretRequest() RequestInfo {
	return RequestInfo{Payload: GetSecretPayload{Objects: SecretObjects{{Path: "/test/item"}}}}
}

// Returns a read of one item by local gh on bus :1.5.
func ghRead() RequestInfo {
	info := getSecretRequest()
	info.SenderInfo = ghSender
	info.SenderInfo.Sender = busSender(":1.5").Sender
	return info
}

// Returns a sender known only by its unique bus name.
func busSender(name sender.UniqueName) SenderInfo {
	return SenderInfo{Sender: &name}
}

// Returns the resolutions in History, newest first.
func historyResolutions(mgr *Manager) []Resolution {
	var out []Resolution
	for _, e := range mgr.History() {
		out = append(out, e.Decision.Resolution())
	}
	return out
}

// A RequireApproval call running in a goroutine of its own.
type approvalCall struct {
	done     chan struct{}
	prompted bool
	err      error
}

// Requires approval of info as the proxy does, without the request's ID.
func requireAsProxy(ctx context.Context, mgr *Manager, info RequestInfo) (bool, error) {
	_, prompted, err := mgr.RequireApproval(ctx, info)
	return prompted, err
}

// Calls RequireApproval in a new goroutine.
func startApproval(ctx context.Context, mgr *Manager, info RequestInfo) *approvalCall {
	c := &approvalCall{done: make(chan struct{})}
	go func() {
		defer close(c.done)
		c.prompted, c.err = requireAsProxy(ctx, mgr, info)
	}()
	return c
}

// Waits until the call returns, and returns its result.
func (c *approvalCall) wait() (prompted bool, err error) {
	<-c.done
	return c.prompted, c.err
}

// Waits until every other goroutine of the synctest bubble is blocked, and
// returns the pending requests, failing the test unless there are n of them.
func waitPending(t *testing.T, mgr *Manager, n int) []Pending {
	t.Helper()
	synctest.Wait()
	pending := mgr.Pending()
	require.Len(t, pending, n, "pending requests")
	return pending
}

// Waits as waitPending does for the one pending request, and returns its ID.
func waitPendingID(t *testing.T, mgr *Manager) RequestID {
	t.Helper()
	return waitPending(t, mgr, 1)[0].ID
}

// Fails the test unless the request goes pending, and cancels it. The manager
// must have no other pending request.
func requirePrompts(t *testing.T, mgr *Manager, info RequestInfo) {
	t.Helper()
	ctx, cancel := context.WithCancel(t.Context())
	call := startApproval(ctx, mgr, info)
	waitPending(t, mgr, 1)
	cancel()
	_, err := call.wait()
	require.ErrorIs(t, err, context.Canceled)
}
