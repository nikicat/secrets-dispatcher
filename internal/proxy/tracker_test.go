package proxy

import (
	"context"
	"testing"

	"github.com/godbus/dbus/v5"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/nikicat/secrets-dispatcher/internal/approval"
	dbustypes "github.com/nikicat/secrets-dispatcher/internal/dbus"
	"github.com/nikicat/secrets-dispatcher/internal/sender"
	"github.com/nikicat/secrets-dispatcher/internal/testutil"
)

// A dbus-daemon and a clientTracker watching it, both closed when the test ends.
type trackerEnv struct {
	t       *testing.T
	addr    string
	tracker *clientTracker
}

func newTrackerEnv(t *testing.T) *trackerEnv {
	t.Helper()
	addr := testutil.StartDBusDaemon(t)
	conn, err := dbus.Connect(addr)
	require.NoError(t, err, "connect tracker")
	t.Cleanup(func() { conn.Close() })

	tracker, err := newClientTracker(conn)
	require.NoError(t, err, "create tracker")
	t.Cleanup(tracker.close)
	return &trackerEnv{t: t, addr: addr, tracker: tracker}
}

func (e *trackerEnv) connect() *dbus.Conn {
	e.t.Helper()
	conn, err := dbus.Connect(e.addr)
	require.NoError(e.t, err, "connect client")
	return conn
}

// Closes the given client and returns once the tracker has seen it leave the
// bus. The bus delivers these signals in order, so the tracker sees a marker
// client closed afterwards leave only after it.
func (e *trackerEnv) disconnectHandled(client *dbus.Conn) {
	e.t.Helper()
	marker := e.connect()
	markerCtx, release := e.tracker.contextForSender(context.Background(), uniqueName(marker))
	defer release()

	require.NoError(e.t, client.Close())
	require.NoError(e.t, marker.Close())
	requireCancelled(e.t, markerCtx, "tracker did not handle the marker client's disconnect")
}

// Checks that clientTracker.contextForSender returns a cancelled context for a
// client that disconnected before the call, as a client killed right after
// calling does.
func TestTrackerContextForDisconnectedClient(t *testing.T) {
	env := newTrackerEnv(t)

	client := env.connect()
	env.disconnectHandled(client)

	ctx, release := env.tracker.contextForSender(context.Background(), uniqueName(client))
	defer release()

	requireCancelled(t, ctx, "context of a disconnected client is not cancelled")
}

// A call that arrives after the tracker closed, while the proxy shuts down, gets
// a cancelled context.
func TestTrackerContextAfterClose(t *testing.T) {
	env := newTrackerEnv(t)
	env.tracker.close()

	ctx, release := env.tracker.contextForSender(context.Background(), uniqueName(env.connect()))
	defer release()

	assert.Error(t, ctx.Err(), "context of a request after close is not cancelled")
}

// Checks that an approval request from a client that disconnected before
// clientTracker.contextForSender ran is cancelled and leaves the pending list.
func TestTrackerDisconnectedClientRequestNotPending(t *testing.T) {
	env := newTrackerEnv(t)
	approvalMgr := approval.NewManagerForTest(approval.ManagerConfig{})
	client := env.connect()
	env.disconnectHandled(client)

	ctx, release := env.tracker.contextForSender(context.Background(), uniqueName(client))
	defer release()

	done := make(chan error, 1)
	go func() {
		items := approval.SecretObjects{{Path: "/test/item", Label: "Test"}}
		_, _, err := approvalMgr.RequireApproval(ctx, approval.RequestInfo{Payload: approval.GetSecretPayload{Objects: items}})
		done <- err
	}()

	err := testutil.Recv(t, done, testutil.BusWait, "RequireApproval did not return")
	assert.ErrorIs(t, err, context.Canceled)
	assert.Zero(t, approvalMgr.PendingCount(), "the request is still pending")
}

// Checks that a tracked client's context is cancelled when it disconnects.
func TestTrackerContextCancelledOnDisconnect(t *testing.T) {
	env := newTrackerEnv(t)

	client := env.connect()
	ctx, release := env.tracker.contextForSender(context.Background(), uniqueName(client))
	defer release()

	requireNotCancelled(t, ctx, "context cancelled while the client is connected")
	client.Close()
	requireCancelled(t, ctx, "context not cancelled after the client disconnected")
}

// Fails the test at once if the given context is already cancelled.
func requireNotCancelled(t *testing.T, ctx context.Context, msg string) {
	t.Helper()
	testutil.NoRecv(t, ctx.Done(), msg)
}

// Fails the test if the given context is not cancelled within testutil.BusWait.
func requireCancelled(t *testing.T, ctx context.Context, msg string) {
	t.Helper()
	testutil.Recv(t, ctx.Done(), testutil.BusWait, msg)
}

// Checks that two requests in flight from one sender are tracked apart
// (issue #6): neither starting nor finishing one cancels the other, and only
// the sender's disconnect cancels what is still pending.
func TestTrackerConcurrentRequestsFromSameSender(t *testing.T) {
	env := newTrackerEnv(t)

	client := env.connect()
	sender := uniqueName(client)

	// Two overlapping requests from the SAME still-connected sender.
	ctxA, releaseA := env.tracker.contextForSender(context.Background(), sender)
	ctxB, releaseB := env.tracker.contextForSender(context.Background(), sender)
	defer releaseB()

	// Registering the second request must not have cancelled the first.
	requireNotCancelled(t, ctxA, "first request was cancelled when a second concurrent request was registered (issue #6)")
	requireNotCancelled(t, ctxB, "second request was cancelled on registration")

	// Completing one request must not cancel its still-pending sibling.
	releaseA()
	requireCancelled(t, ctxA, "released request was not cancelled")
	requireNotCancelled(t, ctxB, "sibling request was cancelled when the other request completed (issue #6)")

	// Disconnecting the sender cancels everything still pending for it.
	client.Close()
	requireCancelled(t, ctxB, "surviving request was not cancelled after sender disconnect")
}

// Only a unique name that lost its owner is a disconnected client.
func TestNameOwnerChangeDisconnected(t *testing.T) {
	signal := func(body ...any) *dbus.Signal {
		return &dbus.Signal{Name: dbustypes.BusDaemonInterface.Member(nameOwnerChanged), Body: body}
	}
	tests := map[string]struct {
		signal *dbus.Signal
		want   sender.UniqueName
		ok     bool
	}{
		"unique name lost":    {signal(":1.7", ":1.7", ""), ":1.7", true},
		"unique name gained":  {signal(":1.7", "", ":1.7"), "", false},
		"well-known name":     {signal("org.example", ":1.7", ""), "", false},
		"wrong body":          {signal(":1.7", ":1.7"), "", false},
		"other signal member": {&dbus.Signal{Name: "org.example.Other", Body: []any{":1.7", ":1.7", ""}}, "", false},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			change, ok := parseNameOwnerChange(tt.signal)
			client, disconnected := change.disconnected()
			assert.Equal(t, tt.ok, ok && disconnected)
			if tt.ok {
				assert.Equal(t, tt.want, client)
			}
		})
	}
}
