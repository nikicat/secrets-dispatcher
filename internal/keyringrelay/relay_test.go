package keyringrelay

import (
	"context"
	"io"
	"net"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/nikicat/secrets-dispatcher/internal/unixsock"
)

// How long a test waits for the relay.
const timeout = 5 * time.Second

// Listens on a new unix socket at path.
func listen(t *testing.T, path unixsock.Path) *net.UnixListener {
	t.Helper()
	l, err := path.Listen()
	require.NoError(t, err)
	t.Cleanup(func() { l.Close() })
	return l
}

// A relay from a session socket to a backend socket, both in a temp dir.
type fixture struct {
	session unixsock.Path
	backend *net.UnixListener
	// Ends the relay and waits for Run to return.
	stop func()
}

// Starts a relay of the Control socket until the test ends, accepting through
// wrap around the session listener.
func newFixture(t *testing.T, wrap func(*net.UnixListener) unixListener) fixture {
	t.Helper()
	dir := unixsock.Dir(t.TempDir())
	sessionDir := dir.Sub("session")
	require.NoError(t, sessionDir.MkdirAll(0o700))
	f := fixture{session: Control.In(sessionDir), backend: listen(t, Control.In(dir))}
	r := Relay{routes: []route{{wrap(listen(t, f.session)), Control.In(dir)}}}
	ctx, cancel := context.WithCancel(context.Background())
	var wg sync.WaitGroup
	wg.Go(func() { r.Run(ctx) }) //nolint:errcheck // returns nil
	f.stop = func() { cancel(); wg.Wait() }
	t.Cleanup(f.stop)
	return f
}

// Leaves the session listener as it is.
func direct(l *net.UnixListener) unixListener { return l }

func (f fixture) dial(t *testing.T) *net.UnixConn {
	t.Helper()
	conn, err := f.session.DialUnix(t.Context())
	require.NoError(t, err)
	t.Cleanup(func() { conn.Close() })
	return conn
}

// Accepts the relayed connection on the backend.
func (f fixture) accept(t *testing.T) *net.UnixConn {
	t.Helper()
	require.NoError(t, f.backend.SetDeadline(time.Now().Add(timeout)))
	conn, err := f.backend.AcceptUnix()
	require.NoError(t, err)
	t.Cleanup(func() { conn.Close() })
	return conn
}

// A client's half-close reaches the backend as EOF, and the backend's answer
// still reaches the client.
func TestRelayRoundTripWithHalfClose(t *testing.T) {
	f := newFixture(t, direct)
	client := f.dial(t)
	request := []byte("\x00\x00\x00\x00\x0cunlock pw\n")
	_, err := client.Write(request)
	require.NoError(t, err)
	require.NoError(t, client.CloseWrite())

	backend := f.accept(t)
	got, err := io.ReadAll(backend)
	require.NoError(t, err, "the client's half-close reaches the backend as EOF")
	assert.Equal(t, request, got)

	_, err = backend.Write([]byte("OK"))
	require.NoError(t, err)
	require.NoError(t, backend.Close())

	answer, err := io.ReadAll(client)
	require.NoError(t, err)
	assert.Equal(t, "OK", string(answer))
}

// The backend half-closes first, and the client can still send to it.
func TestRelayBackendHalfCloseKeepsClientWriting(t *testing.T) {
	f := newFixture(t, direct)
	client := f.dial(t)
	_, err := client.Write([]byte("hello"))
	require.NoError(t, err)
	backend := f.accept(t)

	_, err = backend.Write([]byte("greeting"))
	require.NoError(t, err)
	require.NoError(t, backend.CloseWrite())
	got, err := io.ReadAll(client)
	require.NoError(t, err)
	assert.Equal(t, "greeting", string(got))

	_, err = client.Write([]byte(" after"))
	require.NoError(t, err)
	require.NoError(t, client.CloseWrite())
	got, err = io.ReadAll(backend)
	require.NoError(t, err)
	assert.Equal(t, "hello after", string(got))
}

// Large payloads pass unchanged in both directions at once.
func TestRelayCopiesBothWaysAtOnce(t *testing.T) {
	f := newFixture(t, direct)
	client := f.dial(t)
	backend := f.accept(t)
	up := make([]byte, 1<<20)
	down := make([]byte, 1<<20)
	for i := range up {
		up[i], down[i] = byte(i), byte(i*7)
	}

	var wg sync.WaitGroup
	var gotUp []byte
	wg.Go(func() { gotUp, _ = io.ReadAll(backend) })
	wg.Go(func() { client.Write(up); client.CloseWrite() })
	wg.Go(func() { backend.Write(down); backend.CloseWrite() })
	gotDown, err := io.ReadAll(client)
	require.NoError(t, err)
	wg.Wait()
	assert.Equal(t, up, gotUp)
	assert.Equal(t, down, gotDown)
}

func TestRelayClosesClientWhenBackendIsGone(t *testing.T) {
	f := newFixture(t, direct)
	require.NoError(t, f.backend.Close())
	client := f.dial(t)
	require.NoError(t, client.SetDeadline(time.Now().Add(timeout)))

	got, err := io.ReadAll(client)
	require.NoError(t, err, "the client sees the connection end, not a timeout")
	assert.Empty(t, got)
}

func TestRelayStopsWithContext(t *testing.T) {
	f := newFixture(t, direct)
	client := f.dial(t)
	f.accept(t)

	done := make(chan struct{})
	go func() { f.stop(); close(done) }()
	select {
	case <-done:
	case <-time.After(timeout):
		t.Fatal("Run did not return after ctx ended")
	}
	require.NoError(t, client.SetDeadline(time.Now().Add(timeout)))
	_, err := io.ReadAll(client)
	assert.NoError(t, err, "the relayed connection is closed")
}

// A listener whose first accepts fail as if out of file descriptors.
type flakyListener struct {
	*net.UnixListener
	failures int
}

func (l *flakyListener) AcceptUnix() (*net.UnixConn, error) {
	if l.failures > 0 {
		l.failures--
		return nil, &net.OpError{Op: "accept", Net: "unix", Err: syscall.EMFILE}
	}
	return l.UnixListener.AcceptUnix()
}

// Fails that many accepts on the session listener before letting them through.
func flaky(failures int) func(*net.UnixListener) unixListener {
	return func(l *net.UnixListener) unixListener { return &flakyListener{l, failures} }
}

func TestRelayAcceptsAgainAfterAcceptFails(t *testing.T) {
	f := newFixture(t, flaky(3))
	f.dial(t)
	f.accept(t)
}

func TestInheritedWithoutSocketsRelaysNothing(t *testing.T) {
	t.Setenv("LISTEN_PID", "")
	t.Setenv("LISTEN_FDS", "")
	r, err := Inherited(unixsock.Dir(t.TempDir()))
	require.NoError(t, err)
	assert.Empty(t, r.routes)

	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	r.Run(ctx)
}

func TestSocketNamedRejectsOtherNames(t *testing.T) {
	_, err := SocketNamed("ssh")
	assert.Error(t, err)
}
