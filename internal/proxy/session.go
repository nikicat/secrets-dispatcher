package proxy

import (
	"context"
	"sync"
	"sync/atomic"

	"github.com/godbus/dbus/v5"
	dbustypes "github.com/nikicat/secrets-dispatcher/internal/dbus"
	"github.com/nikicat/secrets-dispatcher/internal/sender"
)

// Maps the sessions that clients open to the backend sessions behind them.
// Each backend session has the client's algorithm, so secrets pass through as
// the backend encoded them (ADR 0001). Only the client that opened a session
// may use or close it.
type SessionManager struct {
	backendConn *dbus.Conn
	mu          sync.RWMutex
	sessions    map[dbus.ObjectPath]clientSession
	counter     atomic.Uint64
}

// A client's session: the backend session behind it and the client that
// opened it.
type clientSession struct {
	upstream dbus.ObjectPath
	owner    sender.UniqueName
}

func NewSessionManager(backendConn *dbus.Conn) *SessionManager {
	return &SessionManager{
		backendConn: backendConn,
		sessions:    make(map[dbus.ObjectPath]clientSession),
	}
}

// The sessions of one client.
type ClientSessions struct {
	m     *SessionManager
	owner sender.UniqueName
}

// Returns the sessions of the client with the given unique name.
func (m *SessionManager) Of(owner sender.UniqueName) ClientSessions {
	return ClientSessions{m: m, owner: owner}
}

// Opens a backend session with the client's algorithm and input, and returns
// the backend's output and the client's session path. Errors with the
// backend's error, such as NotSupported for an algorithm it lacks, which the
// client then gets as it is.
func (c ClientSessions) Create(algorithm string, input dbus.Variant) (output dbus.Variant, clientPath dbus.ObjectPath, err error) {
	obj := c.m.backendConn.Object(string(dbustypes.ServiceName), dbustypes.ServicePath)
	var upstreamPath dbus.ObjectPath
	if err := obj.Call(dbustypes.ServiceInterface.Member("OpenSession"), 0, algorithm, input).Store(&output, &upstreamPath); err != nil {
		return dbus.Variant{}, "", err
	}

	clientPath = dbustypes.SessionPath(c.m.counter.Add(1))
	c.m.mu.Lock()
	c.m.sessions[clientPath] = clientSession{upstream: upstreamPath, owner: c.owner}
	c.m.mu.Unlock()
	return output, clientPath, nil
}

// Returns the upstream session behind the given client session. Errors with
// NoSession when there is none, and AccessDenied when another client opened it.
func (c ClientSessions) Upstream(clientPath dbus.ObjectPath) (dbus.ObjectPath, *dbus.Error) {
	c.m.mu.RLock()
	defer c.m.mu.RUnlock()
	return c.upstreamLocked(clientPath)
}

// Upstream with the manager's lock held.
func (c ClientSessions) upstreamLocked(clientPath dbus.ObjectPath) (dbus.ObjectPath, *dbus.Error) {
	session, ok := c.m.sessions[clientPath]
	switch {
	case !ok:
		return "", dbustypes.ErrSessionNotFound(clientPath)
	case session.owner != c.owner:
		return "", dbustypes.ErrAccessDenied("Session " + string(clientPath) + " belongs to another client")
	}
	return session.upstream, nil
}

// Returns the backend's secret as the given client session carries it, which
// is as the backend encoded it. Errors as Upstream does.
func (c ClientSessions) ForClient(clientPath dbus.ObjectPath, secret dbustypes.Secret) (dbustypes.Secret, *dbus.Error) {
	if _, dbusErr := c.Upstream(clientPath); dbusErr != nil {
		return dbustypes.Secret{}, dbusErr
	}
	secret.Session = clientPath
	return secret, nil
}

// Returns the client's secret as the backend session behind the secret's
// session takes it, which is as the client encoded it. Errors as Upstream does.
func (c ClientSessions) ForUpstream(secret dbustypes.Secret) (dbustypes.Secret, *dbus.Error) {
	upstream, dbusErr := c.Upstream(secret.Session)
	if dbusErr != nil {
		return dbustypes.Secret{}, dbusErr
	}
	secret.Session = upstream
	return secret, nil
}

// Forgets the given client session and closes the upstream session behind it.
// Errors as Upstream does.
func (c ClientSessions) Close(clientPath dbus.ObjectPath) *dbus.Error {
	c.m.mu.Lock()
	upstream, dbusErr := c.upstreamLocked(clientPath)
	if dbusErr == nil {
		delete(c.m.sessions, clientPath)
	}
	c.m.mu.Unlock()
	if dbusErr != nil {
		return dbusErr
	}

	obj := c.m.backendConn.Object(string(dbustypes.ServiceName), upstream)
	if err := obj.Call(dbustypes.SessionInterface.Member("Close"), 0).Err; err != nil {
		return dbustypes.AsDBusError(err)
	}
	return nil
}

// Forgets every client session and closes the upstream sessions behind them,
// giving up on calls that outlast the given context.
func (m *SessionManager) CloseAll(ctx context.Context) {
	m.mu.Lock()
	sessions := m.sessions
	m.sessions = make(map[dbus.ObjectPath]clientSession)
	m.mu.Unlock()

	for _, session := range sessions {
		obj := m.backendConn.Object(string(dbustypes.ServiceName), session.upstream)
		obj.CallWithContext(ctx, dbustypes.SessionInterface.Member("Close"), 0)
	}
}

// Serves Close on the client sessions that its manager opened.
type sessionHandler struct {
	sessions *SessionManager
}

func (h sessionHandler) Close(msg dbus.Message) *dbus.Error {
	return h.sessions.Of(senderOf(msg)).Close(dbustypes.PathOf(msg))
}
