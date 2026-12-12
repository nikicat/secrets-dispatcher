package dbus

import (
	"context"

	"github.com/godbus/dbus/v5"
)

// A bus connection that takes typed names, which become godbus's strings only
// in this file.
type Conn struct{ *dbus.Conn }

// Opens a connection to the bus at the given address.
func Connect(address string) (Conn, error) {
	conn, err := dbus.Connect(address)
	return Conn{conn}, err
}

// Opens a private connection to the user's session bus.
func ConnectSessionBus() (Conn, error) {
	conn, err := dbus.ConnectSessionBus()
	return Conn{conn}, err
}

// Returns the object at the given path of the given peer.
func (c Conn) Object(dest Name, path dbus.ObjectPath) Object {
	return Object{c.Conn.Object(string(dest), path)}
}

// Returns the bus daemon's object.
func (c Conn) BusObject() Object { return Object{c.Conn.BusObject()} }

// Serves v's methods as the given interface at the given path; nil v stops it.
func (c Conn) Export(v any, path dbus.ObjectPath, iface Interface) error {
	return c.Conn.Export(v, path, string(iface))
}

// Serves v's methods as the given interface at every path under the given one.
func (c Conn) ExportSubtree(v any, path dbus.ObjectPath, iface Interface) error {
	return c.Conn.ExportSubtree(v, path, string(iface))
}

func (c Conn) RequestName(name Name, flags dbus.RequestNameFlags) (dbus.RequestNameReply, error) {
	return c.Conn.RequestName(string(name), flags)
}

// Emits the given signal from the object at the given path.
func (c Conn) Emit(path dbus.ObjectPath, signal Member, args ...any) error {
	return c.Conn.Emit(path, string(signal), args...)
}

// A peer's object that takes typed members.
type Object struct{ dbus.BusObject }

func (o Object) Call(method Member, flags dbus.Flags, args ...any) *dbus.Call {
	return o.BusObject.Call(string(method), flags, args...)
}

func (o Object) CallWithContext(ctx context.Context, method Member, flags dbus.Flags, args ...any) *dbus.Call {
	return o.BusObject.CallWithContext(ctx, string(method), flags, args...)
}

// Matches signals from the given sender.
func MatchSender(name Name) dbus.MatchOption { return dbus.WithMatchSender(string(name)) }

// Matches signals of the given interface.
func MatchInterface(iface Interface) dbus.MatchOption {
	return dbus.WithMatchInterface(string(iface))
}

// Returns the match rule for this signal of the bus daemon.
func (m BusDaemonMember) SignalMatch() []dbus.MatchOption {
	return []dbus.MatchOption{
		MatchSender(BusDaemonName),
		MatchInterface(BusDaemonInterface),
		dbus.WithMatchMember(string(m)),
	}
}
