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

// Listens on a new unix socket at path.
func listen(t *testing.T, path unixsock.Path) *net.UnixListener {
	t.Helper()
	l, err := net.ListenUnix("unix", &net.UnixAddr{Name: string(path), Net: "unix"})
	require.NoError(t, err)
	t.Cleanup(func() { l.Close() })
	return l
}

// A relay from a session socket to a backend socket, both in a temp dir.
type fixture struct {
	session unixsock.Path
	backend *net.UnixListener
}

// Starts a relay of a "control" socket until the test ends.
func newFixture(t *testing.T) fixture {
	t.Helper()
	dir := unixsock.Dir(t.TempDir())
	f := fixture{session: dir.Sub("session").Path("control"), backend: listen(t, dir.Path("control"))}
	require.NoError(t, dir.Sub("session").MkdirAll(0o700))
	r := Relay{routes: []route{{listen(t, f.session), dir.Path("control")}}}
	ctx, cancel := context.WithCancel(context.Background())
	var wg sync.WaitGroup
	wg.Go(func() { r.Run(ctx) }) //nolint:errcheck // returns nil
	t.Cleanup(func() { cancel(); wg.Wait() })
	return f
}

func (f fixture) dial(t *testing.T) *net.UnixConn {
	t.Helper()
	conn, err := f.session.Dial(t.Context())
	require.NoError(t, err)
	t.Cleanup(func() { conn.Close() })
	return conn.(*net.UnixConn)
}

// Accepts the relayed connection on the backend.
func (f fixture) accept(t *testing.T) *net.UnixConn {
	t.Helper()
	require.NoError(t, f.backend.SetDeadline(time.Now().Add(5*time.Second)))
	conn, err := f.backend.AcceptUnix()
	require.NoError(t, err)
	t.Cleanup(func() { conn.Close() })
	return conn
}

// The client sends a request and half-closes; the backend reads it to EOF, then
// answers and closes; the client reads the whole answer.
func TestRelayRoundTripWithHalfClose(t *testing.T) {
	f := newFixture(t)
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
	f := newFixture(t)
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
	f := newFixture(t)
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
	f := newFixture(t)
	require.NoError(t, f.backend.Close())
	client := f.dial(t)
	require.NoError(t, client.SetDeadline(time.Now().Add(5*time.Second)))

	got, err := io.ReadAll(client)
	require.NoError(t, err, "the client sees the connection end, not a timeout")
	assert.Empty(t, got)
}

func TestRelayStopsWithContext(t *testing.T) {
	dir := unixsock.Dir(t.TempDir())
	backend := listen(t, dir.Path("control"))
	session := listen(t, dir.Path("session"))
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() { Relay{routes: []route{{session, dir.Path("control")}}}.Run(ctx); close(done) }()
	conn, err := dir.Path("session").Dial(t.Context())
	require.NoError(t, err)
	defer conn.Close()
	require.NoError(t, backend.SetDeadline(time.Now().Add(5*time.Second)))
	relayed, err := backend.AcceptUnix()
	require.NoError(t, err)
	defer relayed.Close()

	cancel()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("Run did not return after ctx ended")
	}
	require.NoError(t, conn.SetDeadline(time.Now().Add(5*time.Second)))
	_, err = io.ReadAll(conn)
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

func TestRelayAcceptsAgainAfterAcceptFails(t *testing.T) {
	dir := unixsock.Dir(t.TempDir())
	backend := listen(t, dir.Path("control"))
	session := &flakyListener{listen(t, dir.Path("session")), 3}
	ctx, cancel := context.WithCancel(t.Context())
	var wg sync.WaitGroup
	wg.Go(func() { Relay{routes: []route{{session, dir.Path("control")}}}.Run(ctx) }) //nolint:errcheck // returns nil
	t.Cleanup(func() { cancel(); wg.Wait() })

	conn, err := dir.Path("session").Dial(t.Context())
	require.NoError(t, err)
	defer conn.Close()
	require.NoError(t, backend.SetDeadline(time.Now().Add(5*time.Second)))
	relayed, err := backend.AcceptUnix()
	require.NoError(t, err, "the connection is relayed once accept recovers")
	relayed.Close()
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
