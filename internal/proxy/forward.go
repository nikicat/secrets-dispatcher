package proxy

import (
	"context"

	"github.com/godbus/dbus/v5"
	dbustypes "github.com/nikicat/secrets-dispatcher/internal/dbus"
	"github.com/nikicat/secrets-dispatcher/internal/sender"
)

// Returns the unique D-Bus name of the sender of an incoming message.
func senderOf(msg dbus.Message) sender.UniqueName {
	return sender.UniqueName(dbustypes.Header[string](msg, dbus.FieldSender))
}

// Returns the member name of an incoming message.
func memberOf(msg dbus.Message) string {
	return dbustypes.Header[string](msg, dbus.FieldMember)
}

// Returns the interface of an incoming message.
func interfaceOf(msg dbus.Message) dbustypes.Interface {
	return dbustypes.Interface(dbustypes.Header[string](msg, dbus.FieldInterface))
}

// Relays a method call to the same path, interface and member on another
// connection, with its body unread, so a prompter exchange passes through
// sealed (ADR 0009).
type callForwarder struct {
	dst     *dbus.Conn
	dstName dbustypes.Name
	flags   dbus.Flags
}

// Re-issues the given call on the destination connection without waiting for
// its reply, which arrives on the returned call's Done channel.
func (f callForwarder) send(msg dbus.Message) *dbus.Call {
	obj := f.dst.Object(string(f.dstName), dbustypes.PathOf(msg))
	return obj.Go(interfaceOf(msg).Member(memberOf(msg)), f.flags, nil, msg.Body...)
}

// Re-issues the given call on the destination connection and returns the
// reply body, or the remote D-Bus error unchanged.
func (f callForwarder) forward(msg dbus.Message) ([]any, *dbus.Error) {
	call := <-f.send(msg).Done
	if err := replyError(call); err != nil {
		return nil, err
	}
	return call.Body, nil
}

// Forwards the given call and drops the reply body.
func (f callForwarder) forwardVoid(msg dbus.Message) *dbus.Error {
	_, err := f.forward(msg)
	return err
}

// Calls the given method of the destination at the given path and waits for
// its reply for at most busQueryTimeout. Errors when the call fails, its reply
// is late, or the given context ends.
func (f callForwarder) call(ctx context.Context, path dbus.ObjectPath, method string, args ...any) error {
	ctx, cancel := context.WithTimeout(ctx, busQueryTimeout)
	defer cancel()
	return f.dst.Object(string(f.dstName), path).CallWithContext(ctx, method, f.flags, args...).Err
}

// Returns the D-Bus error that a finished call returned. Nil when it succeeded.
func replyError(call *dbus.Call) *dbus.Error {
	if call.Err == nil {
		return nil
	}
	return dbustypes.AsDBusError(call.Err)
}
