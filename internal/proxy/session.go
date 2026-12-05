package proxy

import (
	"context"
	"sync"
	"sync/atomic"

	"github.com/godbus/dbus/v5"
	dbustypes "github.com/nikicat/secrets-dispatcher/internal/dbus"
)

// Maps the sessions that clients open to the backend sessions behind them.
// Each backend session has the client's algorithm, so secrets pass through as
// the backend encoded them (ADR 0001).
type SessionManager struct {
	backendConn *dbus.Conn
	mu          sync.RWMutex
	// The backend session behind each client session.
	sessions map[dbus.ObjectPath]dbus.ObjectPath
	counter  atomic.Uint64
}

func NewSessionManager(backendConn *dbus.Conn) *SessionManager {
	return &SessionManager{
		backendConn: backendConn,
		sessions:    make(map[dbus.ObjectPath]dbus.ObjectPath),
	}
}

// Opens a backend session with the client's algorithm and input, and returns
// the backend's output and the client's session path. Errors with the
// backend's error, such as NotSupported for an algorithm it lacks, which the
// client then gets as it is.
func (m *SessionManager) CreateSession(algorithm string, input dbus.Variant) (output dbus.Variant, clientPath dbus.ObjectPath, err error) {
	obj := m.backendConn.Object(dbustypes.BusName, dbustypes.ServicePath)
	var upstreamPath dbus.ObjectPath
	if err := obj.Call(dbustypes.ServiceInterface.Member("OpenSession"), 0, algorithm, input).Store(&output, &upstreamPath); err != nil {
		return dbus.Variant{}, "", err
	}

	clientPath = dbustypes.SessionPath(m.counter.Add(1))
	m.mu.Lock()
	m.sessions[clientPath] = upstreamPath
	m.mu.Unlock()
	return output, clientPath, nil
}

// Returns the upstream session behind the given client session.
func (m *SessionManager) UpstreamSession(clientPath dbus.ObjectPath) (dbus.ObjectPath, bool) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	upstream, ok := m.sessions[clientPath]
	return upstream, ok
}

// Returns the backend's secret as the given client session carries it, which
// is as the backend encoded it. Reports false when no client session has the
// given path.
func (m *SessionManager) ForClient(clientPath dbus.ObjectPath, secret dbustypes.Secret) (dbustypes.Secret, bool) {
	m.mu.RLock()
	_, found := m.sessions[clientPath]
	m.mu.RUnlock()
	secret.Session = clientPath
	return secret, found
}

// Returns the client's secret as the backend session behind the secret's
// session takes it, which is as the client encoded it. Reports false when no
// client session has the secret's session path.
func (m *SessionManager) ForUpstream(secret dbustypes.Secret) (dbustypes.Secret, bool) {
	m.mu.RLock()
	upstream, found := m.sessions[secret.Session]
	m.mu.RUnlock()
	secret.Session = upstream
	return secret, found
}

// Forgets the given client session and closes the upstream session behind it.
func (m *SessionManager) CloseSession(clientPath dbus.ObjectPath) error {
	m.mu.Lock()
	upstream, ok := m.sessions[clientPath]
	if ok {
		delete(m.sessions, clientPath)
	}
	m.mu.Unlock()

	if !ok {
		return dbustypes.ErrSessionNotFound(string(clientPath))
	}

	obj := m.backendConn.Object(dbustypes.BusName, upstream)
	call := obj.Call(dbustypes.SessionInterface.Member("Close"), 0)
	return call.Err
}

// Forgets every client session and closes the upstream sessions behind them,
// giving up on calls that outlast the given context.
func (m *SessionManager) CloseAll(ctx context.Context) {
	m.mu.Lock()
	sessions := m.sessions
	m.sessions = make(map[dbus.ObjectPath]dbus.ObjectPath)
	m.mu.Unlock()

	for _, upstream := range sessions {
		obj := m.backendConn.Object(dbustypes.BusName, upstream)
		obj.CallWithContext(ctx, dbustypes.SessionInterface.Member("Close"), 0)
	}
}

// Serves Close on the client sessions that its manager opened.
type sessionHandler struct {
	sessions *SessionManager
}

func (h sessionHandler) Close(msg dbus.Message) *dbus.Error {
	if err := h.sessions.CloseSession(dbustypes.PathOf(msg)); err != nil {
		return dbustypes.AsDBusError(err)
	}
	return nil
}
