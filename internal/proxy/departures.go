package proxy

import (
	"context"
	"sync"

	"github.com/godbus/dbus/v5"
	dbustypes "github.com/nikicat/secrets-dispatcher/internal/dbus"
	"github.com/nikicat/secrets-dispatcher/internal/sender"
)

// A connection on one bus, named by its unique name there.
type busPeer struct {
	conn *dbus.Conn
	name sender.UniqueName
}

// Checks whether the peer is still connected to its bus. False when the bus
// cannot be asked.
func (p busPeer) connected() bool { return busDaemon{p.conn}.nameHasOwner(p.name.BusName()) }

// Checks a watched peer once its watch is in place. A test swaps it to act
// between the two.
var peerConnected = busPeer.connected

// The match rule for the signal that the peer left its bus.
func (p busPeer) departureMatch() []dbus.MatchOption {
	return []dbus.MatchOption{
		dbus.WithMatchSender(dbustypes.BusDaemonName),
		dbus.WithMatchInterface(string(dbustypes.BusDaemonInterface)),
		dbus.WithMatchMember(nameOwnerChanged),
		dbus.WithMatchArg(0, string(p.name)),
	}
}

// Closes a watcher's channel when the peer it watches leaves the session bus
// or the backend bus.
type departureRouter struct {
	frontSignals, backendSignals chan *dbus.Signal
	frontConn, backendConn       *dbus.Conn
	connected                    func(busPeer) bool

	// For each watched peer, the channel that its watchers share, which closes
	// when it leaves. A unique name never returns, so its entry goes with it.
	departures sync.Map // busPeer → chan struct{}

	stop    chan struct{}
	stopped chan struct{}
}

// Returns a router that reads the departures on both connections until close.
func newDepartureRouter(frontConn, backendConn *dbus.Conn) *departureRouter {
	r := &departureRouter{
		frontSignals:   make(chan *dbus.Signal, 16),
		backendSignals: make(chan *dbus.Signal, 16),
		frontConn:      frontConn,
		backendConn:    backendConn,
		connected:      peerConnected,
		stop:           make(chan struct{}),
		stopped:        make(chan struct{}),
	}
	frontConn.Signal(r.frontSignals)
	backendConn.Signal(r.backendSignals)
	go r.run()
	return r
}

func (r *departureRouter) run() {
	defer close(r.stopped)
	frontSignals, backendSignals := r.frontSignals, r.backendSignals
	for {
		select {
		case sig, ok := <-frontSignals:
			if !ok {
				frontSignals = nil
				continue
			}
			r.route(r.frontConn, sig)
		case sig, ok := <-backendSignals:
			if !ok {
				backendSignals = nil
				continue
			}
			r.route(r.backendConn, sig)
		case <-r.stop:
			return
		}
	}
}

// Tells the watchers of the peer that the signal reports gone. A unique name
// never returns, so its watches end with it.
func (r *departureRouter) route(conn *dbus.Conn, sig *dbus.Signal) {
	change, ok := parseNameOwnerChange(sig)
	if !ok {
		return
	}
	name, ok := change.disconnected()
	if !ok {
		return
	}
	r.depart(busPeer{conn, name})
}

// Tells the watchers of the peer that it left.
func (r *departureRouter) depart(peer busPeer) {
	if left, ok := r.departures.LoadAndDelete(peer); ok {
		close(left.(chan struct{}))
	}
}

// Returns a channel that closes once the peer leaves its bus, or soon when it
// has already gone. The match rule is dropped when the given context ends.
func (r *departureRouter) watch(ctx context.Context, peer busPeer) <-chan struct{} {
	left, _ := r.departures.LoadOrStore(peer, make(chan struct{}))
	go func() {
		// Errors are left to the check below: a peer that cannot be watched is
		// still seen if it is already gone.
		_ = peer.conn.AddMatchSignal(peer.departureMatch()...)
		if !r.connected(peer) {
			r.depart(peer)
		}
		<-ctx.Done()
		ctx, cancel := context.WithTimeout(context.Background(), busQueryTimeout)
		defer cancel()
		_ = peer.conn.RemoveMatchSignalContext(ctx, peer.departureMatch()...)
	}()
	return left.(chan struct{})
}

// Stops routing. A watch that comes later closes only when its peer has
// already gone.
func (r *departureRouter) close() {
	close(r.stop)
	<-r.stopped
	r.frontConn.RemoveSignal(r.frontSignals)
	r.backendConn.RemoveSignal(r.backendSignals)
}
