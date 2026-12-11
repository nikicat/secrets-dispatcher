// Package keyringrelay relays the session's gnome-keyring sockets to the
// gnome-keyring backend, so that PAM's unlock at login reaches the one keyring
// that runs (ADR 0027).
package keyringrelay

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"net"
	"slices"
	"sync"
	"time"

	"github.com/coreos/go-systemd/v22/activation"

	"github.com/nikicat/secrets-dispatcher/internal/poll"
	"github.com/nikicat/secrets-dispatcher/internal/unixsock"
)

// The file name of a socket in a gnome-keyring control directory. The name is
// the same in the session's and the backend's control directory, and it is the
// FileDescriptorName of the listener that systemd passes the relay (ADR 0027).
type Socket string

const (
	// The socket that PAM sends the login password to.
	Control Socket = "control"
	PKCS11  Socket = "pkcs11"
)

// Returns the Socket that has the given name. Errors when there is none.
func SocketNamed(name string) (Socket, error) {
	if s := Socket(name); slices.Contains([]Socket{Control, PKCS11}, s) {
		return s, nil
	}
	return "", fmt.Errorf("no gnome-keyring socket is named %q", name)
}

func (s Socket) In(dir unixsock.Dir) unixsock.Path { return dir.Path(string(s)) }

type route struct {
	listener unixListener
	target   unixsock.Path
}

// The part of *net.UnixListener a route uses.
type unixListener interface {
	AcceptUnix() (*net.UnixConn, error)
	Addr() net.Addr
	Close() error
}

var _ unixListener = (*net.UnixListener)(nil)

func (rt route) LogValue() slog.Value {
	return slog.GroupValue(slog.Any("listen", rt.listener.Addr()), slog.Any("target", rt.target))
}

var _ slog.LogValuer = route{}

// Relays each connection byte for byte and leaves the gnome-keyring protocols
// unread (ADR 0027). It never logs what passes through, such as the login
// password.
type Relay struct{ routes []route }

// Returns a relay from each listener that systemd passed this process to the
// Socket in dir that the listener is named for. Takes the listeners out of the
// environment. Errors when a listener is not a unix socket or names no Socket.
func Inherited(dir unixsock.Dir) (Relay, error) {
	named, err := activation.ListenersWithNames()
	if err != nil {
		return Relay{}, err
	}
	var r Relay
	for name, listeners := range named {
		socket, err := SocketNamed(name)
		if err != nil {
			return Relay{}, err
		}
		for _, l := range listeners {
			ul, ok := l.(*net.UnixListener)
			if !ok {
				return Relay{}, fmt.Errorf("inherited socket %s is not a unix socket", name)
			}
			r.routes = append(r.routes, route{ul, socket.In(dir)})
		}
	}
	return r, nil
}

// Relays until ctx ends, then closes the listeners and the connections.
// Returns nil.
func (r Relay) Run(ctx context.Context) error {
	var wg sync.WaitGroup
	for _, rt := range r.routes {
		slog.Info("relaying keyring socket", "route", rt)
		wg.Go(func() { rt.serve(ctx) })
	}
	<-ctx.Done()
	for _, rt := range r.routes {
		rt.listener.Close()
	}
	wg.Wait()
	return nil
}

// How long a route waits before it accepts again after a failed accept, as
// net/http's Server.Serve does.
var acceptBackoff = poll.Backoff{Min: 5 * time.Millisecond, Max: time.Second}

// Relays each connection the listener accepts, until ctx ends, and returns when
// those connections have ended. A failed accept, such as one out of file
// descriptors, is retried with backoff.
func (rt route) serve(ctx context.Context) {
	var conns sync.WaitGroup
	defer conns.Wait()
	acceptBackoff.Retry(ctx, func(reset func()) error { //nolint:errcheck // ends only with ctx
		for {
			client, err := rt.listener.AcceptUnix()
			if err != nil {
				return err
			}
			reset()
			conns.Go(func() { rt.relay(ctx, client) })
		}
	}, func(err error, delay time.Duration) {
		slog.Warn("keyring relay cannot accept, retrying", "route", rt, "error", err, "after", delay)
	})
}

// Connects client to the target and copies both ways until both ends close.
func (rt route) relay(ctx context.Context, client *net.UnixConn) {
	defer client.Close()
	backend, err := rt.target.DialUnix(ctx)
	if err != nil {
		slog.Warn("keyring relay cannot reach the backend", "route", rt, "error", err)
		return
	}
	defer backend.Close()
	stop := context.AfterFunc(ctx, func() { client.Close(); backend.Close() })
	defer stop()
	pipe(client, backend)
}

// Copies a to b and b to a, as copyHalf does, and returns when both directions
// have ended.
func pipe(a, b *net.UnixConn) {
	var wg sync.WaitGroup
	wg.Go(func() { copyHalf(b, a) })
	wg.Go(func() { copyHalf(a, b) })
	wg.Wait()
}

// Copies src to dst until src ends, and then closes dst for writing. An error
// closes both connections.
func copyHalf(dst, src *net.UnixConn) {
	if _, err := io.Copy(dst, src); err != nil {
		src.Close()
		dst.Close()
		return
	}
	dst.CloseWrite() //nolint:errcheck // fails only once dst is closed
}
