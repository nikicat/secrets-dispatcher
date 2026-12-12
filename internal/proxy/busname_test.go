package proxy

import (
	"sync"
	"testing"
	"time"

	"github.com/godbus/dbus/v5"
	"github.com/stretchr/testify/require"

	"github.com/nikicat/secrets-dispatcher/internal/approval"
	dbustypes "github.com/nikicat/secrets-dispatcher/internal/dbus"
	"github.com/nikicat/secrets-dispatcher/internal/sender"
	"github.com/nikicat/secrets-dispatcher/internal/testutil"
)

func TestProxyTakesBusNameWhenHolderLeaves(t *testing.T) {
	frontAddr, backendAddr := testutil.StartDBusDaemon(t), testutil.StartDBusDaemon(t)

	holder, err := dbustypes.Connect(frontAddr)
	require.NoError(t, err)
	claimTestName(t, holder, dbustypes.ServiceName)

	p := startTestProxy(t, frontAddr, backendAddr)

	observer, err := dbustypes.Connect(frontAddr)
	require.NoError(t, err)
	t.Cleanup(func() { observer.Close() })
	got, err := busDaemon{observer}.nameOwner(dbustypes.ServiceName)
	require.NoError(t, err)
	require.Equal(t, uniqueName(holder), got)

	holder.Close()
	require.Eventually(t, func() bool {
		got, err := busDaemon{observer}.nameOwner(dbustypes.ServiceName)
		return err == nil && got == uniqueName(p.conn.frontConn)
	}, testutil.BusWait, 50*time.Millisecond)
}

func TestProxyFailsWhenSessionBusNameIsHeld(t *testing.T) {
	frontAddr, backendAddr := testutil.StartDBusDaemon(t), testutil.StartDBusDaemon(t)

	holder, err := dbustypes.Connect(frontAddr)
	require.NoError(t, err)
	t.Cleanup(func() { holder.Close() })
	claimTestName(t, holder, dbustypes.ServiceName)

	backendConn, err := dbustypes.Connect(backendAddr)
	require.NoError(t, err)
	frontConn, err := dbustypes.Connect(frontAddr)
	require.NoError(t, err)
	p := New(approval.ClientClaim{Name: approval.ClientName(t.Name())}, approval.NewDisabledManager(), Config{Local: &sender.ChainReader{}})
	require.ErrorIs(t, p.ConnectWith(frontConn, backendConn), errBusNameTaken)
}

func TestProxyReleasesBusNameBeforeClosingBackend(t *testing.T) {
	// The backend's Session.Close holds shutdown until the test lets it go.
	closing, released := make(chan struct{}), make(chan struct{})
	mock := testutil.NewMockSecretService()
	mock.BeforeSessionClose = func() { close(closing); <-released }
	env := newMockServiceEnvFor(t, mock)
	openPlainSession(t, env.client)

	successor, err := dbustypes.Connect(env.frontAddr)
	require.NoError(t, err)
	t.Cleanup(func() { successor.Close() })
	reply, err := successor.RequestName(dbustypes.ServiceName, 0)
	require.NoError(t, err)
	require.Equal(t, dbus.RequestNameReplyInQueue, reply)

	// Runs before the proxy's own cleanup, so a failed wait does not leave its Close stuck.
	release := sync.OnceFunc(func() { close(released) })
	t.Cleanup(release)
	closed := make(chan struct{})
	go func() { env.proxy.Close(); close(closed) }()
	testutil.Recv(t, closing, testutil.BusWait, "backend Session.Close not reached")
	got, err := busDaemon{successor}.nameOwner(dbustypes.ServiceName)
	release()
	testutil.Recv(t, closed, testutil.BusWait, "proxy Close did not return")
	require.NoError(t, err)
	require.Equal(t, uniqueName(successor), got, "the name has moved on while the backend is still closing")
}

// Returns the unique name that owns the given name. Errors when the name has no
// owner.
func (d busDaemon) nameOwner(name dbustypes.Name) (sender.UniqueName, error) {
	var owner sender.UniqueName
	err := d.query(dbustypes.GetNameOwnerMethod, name, &owner)
	return owner, err
}
