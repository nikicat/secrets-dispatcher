package proxy

import (
	"context"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/nikicat/secrets-dispatcher/internal/dbus"
	"github.com/nikicat/secrets-dispatcher/internal/sender"
	"github.com/nikicat/secrets-dispatcher/internal/testutil"
)

// A session that closes while its call waits on the backend must not get its
// secret back.
func TestSessionManagerRefusesUnknownSession(t *testing.T) {
	m := NewSessionManager(dbus.Conn{})
	closed := dbus.SessionPath(1)

	_, dbusErr := m.Of(":1.1").ForClient(closed, dbus.Secret{Value: []byte("hunter2")})
	require.NotNil(t, dbusErr)

	_, dbusErr = m.Of(":1.1").ForUpstream(dbus.Secret{Session: closed, Value: []byte("hunter2")})
	assert.NotNil(t, dbusErr)
}

// A backend session whose Close answers only once the test has ended.
type stalledSession struct{ release chan struct{} }

func (s stalledSession) Close() *dbus.Error {
	<-s.release
	return nil
}

// A stalled backend must not hang closing the sessions: the calls give up when
// the close deadline passes.
func TestSessionManagerCloseAllGivesUpOnStalledBackend(t *testing.T) {
	backendAddr := testutil.StartDBusDaemon(t)
	backend, err := dbus.Connect(backendAddr)
	require.NoError(t, err)
	t.Cleanup(func() { backend.Close() })
	stalled := stalledSession{release: make(chan struct{})}
	t.Cleanup(func() { close(stalled.release) })
	const upstream = dbus.ObjectPath("/org/freedesktop/secrets/session/stalled")
	require.NoError(t, backend.Export(stalled, upstream, dbus.SessionInterface))
	claimTestName(t, backend, dbus.ServiceName)

	proxyConn, err := dbus.Connect(backendAddr)
	require.NoError(t, err)
	t.Cleanup(func() { proxyConn.Close() })

	synctest.Test(t, func(t *testing.T) {
		m := NewSessionManager(proxyConn)
		m.sessions[dbus.SessionPath(1)] = clientSession{upstream: upstream, owner: ":1.1"}
		ctx, cancel := context.WithTimeout(t.Context(), closeTimeout)
		defer cancel()

		start := time.Now()
		m.CloseAll(ctx)
		assert.Equal(t, closeTimeout, time.Since(start))
	})
}

// A client's Session.Close closes the upstream session behind it, rather than
// leaving it open until the proxy disconnects.
func TestSessionCloseClosesUpstream(t *testing.T) {
	env := newMockServiceEnv(t)

	clientPath := openPlainSession(t, env.client)
	upstream, dbusErr := env.proxy.conn.h.sessions.Of(sender.UniqueName(env.client.Names()[0])).Upstream(clientPath)
	require.Nil(t, dbusErr)
	require.True(t, env.mock.HasSession(upstream))

	session := env.client.Object(dbus.ServiceName, clientPath)
	require.NoError(t, session.Call(dbus.SessionInterface.Member("Close"), 0).Err)
	assert.False(t, env.mock.HasSession(upstream), "upstream session still open")

	err := session.Call(dbus.SessionInterface.Member("Close"), 0).Err
	var closeErr dbus.Error
	require.ErrorAs(t, err, &closeErr)
	assert.Equal(t, string(dbus.NoSession), closeErr.Name)
}

// Another client can neither close a client's session nor pass secrets
// through it.
func TestSessionRefusesAnotherClient(t *testing.T) {
	env := newMockServiceEnv(t)
	clientPath := openPlainSession(t, env.client)
	owner := sender.UniqueName(env.client.Names()[0])

	other, err := dbus.Connect(env.frontAddr)
	require.NoError(t, err)
	t.Cleanup(func() { other.Close() })

	err = other.Object(dbus.ServiceName, clientPath).Call(dbus.SessionInterface.Member("Close"), 0).Err
	var closeErr dbus.Error
	require.ErrorAs(t, err, &closeErr)
	assert.Equal(t, string(dbus.AccessDenied), closeErr.Name)

	sessions := env.proxy.conn.h.sessions
	others := sessions.Of(sender.UniqueName(other.Names()[0]))
	_, dbusErr := others.ForUpstream(dbus.Secret{Session: clientPath})
	assert.Equal(t, string(dbus.AccessDenied), dbusErr.Name)
	_, dbusErr = others.ForClient(clientPath, dbus.Secret{})
	assert.Equal(t, string(dbus.AccessDenied), dbusErr.Name)

	_, dbusErr = sessions.Of(owner).Upstream(clientPath)
	assert.Nil(t, dbusErr, "the owner's session must stay open")
}
