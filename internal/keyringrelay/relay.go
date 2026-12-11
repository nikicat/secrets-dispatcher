// Package keyringrelay relays the session's gnome-keyring sockets, which
// systemd passes to serve, to the gnome-keyring backend's (ADR 0027).
package keyringrelay

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"net"
	"sync"
	"time"

	"github.com/coreos/go-systemd/v22/activation"

	"github.com/nikicat/secrets-dispatcher/internal/poll"
	"github.com/nikicat/secrets-dispatcher/internal/unixsock"
)

// A listener whose connections go to one socket of the backend.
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

// Relays the connections of its listeners byte for byte. It does not read the
// gnome-keyring protocols, so it never logs what passes through.
type Relay struct{ routes []route }

// Returns the relay of the listeners that systemd passed this process, each
// to the socket in dir with its FileDescriptorName. With none passed, the relay
// has nothing to do. Takes the listeners out of the environment, so children
// do not inherit them. Errors when a listener is not a unix socket.
func Inherited(dir unixsock.Dir) (Relay, error) {
	named, err := activation.ListenersWithNames()
	if err != nil {
		return Relay{}, err
	}
	var r Relay
	for name, listeners := range named {
		for _, l := range listeners {
			ul, ok := l.(*net.UnixListener)
			if !ok {
				return Relay{}, fmt.Errorf("inherited socket %s is not a unix socket", name)
			}
			r.routes = append(r.routes, route{ul, dir.Path(name)})
		}
	}
	return r, nil
}

// Relays until ctx ends, then closes the listeners and the connections.
// Returns nil.
func (r Relay) Run(ctx context.Context) error {
	var wg sync.WaitGroup
	for _, rt := range r.routes {
		slog.Info("relaying keyring socket", "listen", rt.listener.Addr(), "to", rt.target)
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

// Accepts until ctx ends. A failed accept, such as one out of file descriptors,
// is retried with backoff, so the listener never stays open with nobody accepting.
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
		slog.Warn("keyring relay cannot accept, retrying", "listen", rt.listener.Addr(), "error", err, "after", delay)
	})
}

// Connects client to the target and copies both ways until both ends close.
func (rt route) relay(ctx context.Context, client *net.UnixConn) {
	defer client.Close()
	conn, err := rt.target.Dial(ctx)
	if err != nil {
		slog.Warn("keyring relay cannot reach the backend", "target", rt.target, "error", err)
		return
	}
	backend := conn.(*net.UnixConn)
	defer backend.Close()
	stop := context.AfterFunc(ctx, func() { client.Close(); backend.Close() })
	defer stop()
	pipe(client, backend)
}

// Copies a to b and b to a. The end of one direction is passed on as a
// half-close; an error in either closes both. Returns when both are done.
func pipe(a, b *net.UnixConn) {
	var wg sync.WaitGroup
	wg.Go(func() { copyHalf(b, a) })
	wg.Go(func() { copyHalf(a, b) })
	wg.Wait()
}

// Copies src to dst until src ends, then closes dst for writing.
func copyHalf(dst, src *net.UnixConn) {
	if _, err := io.Copy(dst, src); err != nil {
		src.Close()
		dst.Close()
		return
	}
	dst.CloseWrite() //nolint:errcheck // fails only once dst is closed
}
