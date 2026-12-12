package proxy

import (
	"context"
	"fmt"
	"sync"

	"github.com/godbus/dbus/v5"
	dbustypes "github.com/nikicat/secrets-dispatcher/internal/dbus"
	"github.com/nikicat/secrets-dispatcher/internal/sender"
)

// A peer named by its unique name on the bus that conn is attached to.
type busPeer struct {
	conn dbustypes.Conn
	name sender.UniqueName
}

// Checks whether the peer is still connected to its bus. False when the bus
// cannot be asked.
func (p busPeer) connected() bool { return busDaemon{p.conn}.nameHasOwner(p.name.BusName()) }

// Checks whether a watched peer is still connected, once its watch is in
// place. A test swaps it to act between the watch and the check.
var peerConnected = busPeer.connected

// Closes a watcher's channel when the peer it watches leaves the session bus
// or the backend bus.
type departureRouter struct {
	buses []*busDepartures

	// For each watched peer, the channel that its watchers share, which closes
	// when it leaves. A unique name never returns, so its entry goes with it.
	departures sync.Map // busPeer → chan struct{}
}

// Returns a router that reads the departures on both connections until close.
// Errors when either bus refuses the match rule.
func newDepartureRouter(frontConn, backendConn dbustypes.Conn) (*departureRouter, error) {
	r := &departureRouter{}
	for _, conn := range []dbustypes.Conn{frontConn, backendConn} {
		bus, err := newBusDepartures(conn, r.depart)
		if err != nil {
			r.close()
			return nil, err
		}
		r.buses = append(r.buses, bus)
	}
	return r, nil
}

// Tells the watchers of the peer that it left.
func (r *departureRouter) depart(peer busPeer) {
	if left, ok := r.departures.LoadAndDelete(peer); ok {
		close(left.(chan struct{}))
	}
}

// Returns a channel that closes when the peer leaves its bus, or soon if it
// has already gone.
func (r *departureRouter) watch(peer busPeer) <-chan struct{} {
	left, _ := r.departures.LoadOrStore(peer, make(chan struct{}))
	go func() {
		if !peerConnected(peer) {
			r.depart(peer)
		}
	}()
	return left.(chan struct{})
}

// Stops routing. A watch that comes later closes only when its peer has
// already gone.
func (r *departureRouter) close() {
	for _, bus := range r.buses {
		bus.close()
	}
}

// The NameOwnerChanged signals of one bus, read until close.
type busDepartures struct {
	conn    dbustypes.Conn
	signals chan *dbus.Signal
	depart  func(busPeer)
	stop    chan struct{}
	stopped chan struct{}
}

// Starts passing each peer that leaves the bus of conn to depart. Errors when
// the bus refuses the match rule.
func newBusDepartures(conn dbustypes.Conn, depart func(busPeer)) (*busDepartures, error) {
	if err := conn.AddMatchSignal(dbustypes.NameOwnerChangedSignal.SignalMatch()...); err != nil {
		return nil, fmt.Errorf("watch departures: %w", err)
	}
	b := &busDepartures{
		conn:    conn,
		signals: make(chan *dbus.Signal, 16),
		depart:  depart,
		stop:    make(chan struct{}),
		stopped: make(chan struct{}),
	}
	conn.Signal(b.signals)
	go b.read()
	return b, nil
}

// Passes each peer that a signal reports disconnected to depart, until close.
func (b *busDepartures) read() {
	defer close(b.stopped)
	for {
		select {
		case sig, ok := <-b.signals:
			if !ok {
				return
			}
			if name, ok := disconnectedBy(sig); ok {
				b.depart(busPeer{b.conn, name})
			}
		case <-b.stop:
			return
		}
	}
}

// Stops reading and drops the subscription. A rule the bus fails to drop stays
// until the connection closes.
func (b *busDepartures) close() {
	close(b.stop)
	<-b.stopped
	b.conn.RemoveSignal(b.signals)
	ctx, cancel := withBusTimeout(context.Background())
	defer cancel()
	_ = b.conn.RemoveMatchSignalContext(ctx, dbustypes.NameOwnerChangedSignal.SignalMatch()...)
}
