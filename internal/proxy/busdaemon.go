package proxy

import (
	"context"
	"time"

	"github.com/godbus/dbus/v5"
	dbustypes "github.com/nikicat/secrets-dispatcher/internal/dbus"
	"github.com/nikicat/secrets-dispatcher/internal/procutil"
	"github.com/nikicat/secrets-dispatcher/internal/sender"
)

// The bus daemon that one connection is attached to.
type busDaemon struct {
	conn *dbus.Conn
}

// A method of the bus daemon. Each one takes a bus name.
type busDaemonMethod string

const (
	nameHasOwnerMethod   busDaemonMethod = "NameHasOwner"
	getNameOwnerMethod   busDaemonMethod = "GetNameOwner"
	releaseNameMethod    busDaemonMethod = "ReleaseName"
	connectionPIDMethod  busDaemonMethod = "GetConnectionUnixProcessID"
	connectionUserMethod busDaemonMethod = "GetConnectionUnixUser"
)

func (d busDaemon) call(ctx context.Context, method busDaemonMethod, name dbustypes.Name) *dbus.Call {
	return d.conn.BusObject().CallWithContext(ctx, dbustypes.BusDaemonInterface.Member(string(method)), 0, string(name))
}

// How long a query waits for the bus daemon's reply. No caller has a context
// to bound it: they serve D-Bus calls, and godbus gives a method none.
const busQueryTimeout = 5 * time.Second

// Asks the bus daemon and stores its reply in out. Errors when the call fails
// or busQueryTimeout passes.
func (d busDaemon) query(method busDaemonMethod, name dbustypes.Name, out any) error {
	ctx, cancel := context.WithTimeout(context.Background(), busQueryTimeout)
	defer cancel()
	return d.call(ctx, method, name).Store(out)
}

// Checks whether the given name has an owner on the bus. An activatable name
// that is not running has none, and asking does not start it. False when the
// bus cannot be asked.
func (d busDaemon) nameHasOwner(name dbustypes.Name) bool {
	var has bool
	if err := d.query(nameHasOwnerMethod, name, &has); err != nil {
		return false
	}
	return has
}

// Returns the unique name that owns the given name. Errors when the name has no
// owner.
func (d busDaemon) nameOwner(name dbustypes.Name) (sender.UniqueName, error) {
	var owner sender.UniqueName
	err := d.query(getNameOwnerMethod, name, &owner)
	return owner, err
}

// Releases the given name the connection owns, giving up when the given context
// ends.
func (d busDaemon) releaseName(ctx context.Context, name dbustypes.Name) {
	d.call(ctx, releaseNameMethod, name)
}

func (d busDaemon) connectionPID(name sender.UniqueName) (procutil.PID, error) {
	var pid procutil.PID
	err := d.query(connectionPIDMethod, name.BusName(), &pid)
	return pid, err
}

func (d busDaemon) connectionUser(name sender.UniqueName) (procutil.UID, error) {
	var uid procutil.UID
	err := d.query(connectionUserMethod, name.BusName(), &uid)
	return uid, err
}
