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

func (d busDaemon) call(ctx context.Context, method string, arg string) *dbus.Call {
	return d.conn.BusObject().CallWithContext(ctx, dbustypes.BusDaemonInterface.Member(method), 0, arg)
}

// How long a query waits for the bus daemon's reply. No caller has a context
// to bound it: they serve D-Bus calls, and godbus gives a method none.
const busQueryTimeout = 5 * time.Second

// Asks the bus daemon and stores its reply in out. Errors when the call fails
// or busQueryTimeout passes.
func (d busDaemon) query(method, arg string, out any) error {
	ctx, cancel := context.WithTimeout(context.Background(), busQueryTimeout)
	defer cancel()
	return d.call(ctx, method, arg).Store(out)
}

// Checks whether the given name has an owner on the bus. An activatable name
// that is not running has none, and asking does not start it. False when the
// bus cannot be asked.
func (d busDaemon) nameHasOwner(name string) bool {
	var has bool
	if err := d.query("NameHasOwner", name, &has); err != nil {
		return false
	}
	return has
}

// Returns the unique name that owns the given name. Errors when the name has no
// owner.
func (d busDaemon) nameOwner(name string) (sender.UniqueName, error) {
	var owner sender.UniqueName
	err := d.query("GetNameOwner", name, &owner)
	return owner, err
}

// Releases the given name the connection owns, giving up when the given context
// ends.
func (d busDaemon) releaseName(ctx context.Context, name string) {
	d.call(ctx, "ReleaseName", name)
}

func (d busDaemon) connectionPID(name sender.UniqueName) (procutil.PID, error) {
	var pid procutil.PID
	err := d.query("GetConnectionUnixProcessID", string(name), &pid)
	return pid, err
}

func (d busDaemon) connectionUser(name sender.UniqueName) (procutil.UID, error) {
	var uid procutil.UID
	err := d.query("GetConnectionUnixUser", string(name), &uid)
	return uid, err
}
