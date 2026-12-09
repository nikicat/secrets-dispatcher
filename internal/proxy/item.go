package proxy

import (
	"log/slog"

	"github.com/godbus/dbus/v5"
	"github.com/nikicat/secrets-dispatcher/internal/approval"
	dbustypes "github.com/nikicat/secrets-dispatcher/internal/dbus"
)

// Serves org.freedesktop.Secret.Item.
type ItemHandler struct {
	*handler
}

// Items under a collection's name. An item under an alias path is not served
// (ARCHITECTURE.md, "How a request is decided").
type itemObjects struct{}

func (itemObjects) parse(path dbus.ObjectPath) (secretPath, bool) {
	ref, ok := dbustypes.ParseItemPath(path)
	return secretPath{path, ref}, ok && !ref.Alias
}

// Deletes the item when the request is approved. Errors with AccessDenied when
// it is denied or expires.
func (i *ItemHandler) Delete(msg dbus.Message) (prompt dbus.ObjectPath, dbusErr *dbus.Error) {
	rec := i.logger.Call("Item.Delete", slog.Any("item", dbustypes.PathOf(msg)))
	defer func() { rec.End(dbusErr) }()
	caller, release := i.startApprovalCaller(rec, msg)
	defer release()

	obj, dbusErr := caller.called(itemObjects{}, msg)
	if dbusErr != nil {
		return dbustypes.NoObject, dbusErr
	}
	upstreamCall, dbusErr := caller.requireApproval(approval.DeletePayload{Object: caller.itemInfo(obj)})
	if dbusErr != nil {
		return dbustypes.NoObject, dbusErr
	}

	call := i.callUpstream(upstreamCall, obj.Path, dbustypes.ItemInterface.Member("Delete"))
	if err := call.Store(&prompt); err != nil {
		return dbustypes.NoObject, dbustypes.ErrFailed(err)
	}
	return prompt, nil
}

// Returns the item's secret, encoded for the given session, when the request is
// approved. Errors with AccessDenied when it is denied or expires, and with
// NoSession when the given session is unknown.
func (i *ItemHandler) GetSecret(msg dbus.Message, session dbus.ObjectPath) (_ dbustypes.Secret, dbusErr *dbus.Error) {
	rec := i.logger.Call("Item.GetSecret", slog.Any("item", dbustypes.PathOf(msg)))
	defer func() { rec.End(dbusErr) }()
	caller, release := i.startApprovalCaller(rec, msg)
	defer release()

	obj, dbusErr := caller.called(itemObjects{}, msg)
	if dbusErr != nil {
		return dbustypes.Secret{}, dbusErr
	}
	upstreamCall, dbusErr := caller.requireApproval(approval.GetSecretPayload{Objects: approval.SecretObjects{caller.itemInfo(obj)}})
	if dbusErr != nil {
		return dbustypes.Secret{}, dbusErr
	}

	upstreamSession, dbusErr := caller.sessions().Upstream(session)
	if dbusErr != nil {
		return dbustypes.Secret{}, dbusErr
	}
	call := i.callUpstream(upstreamCall, obj.Path, dbustypes.ItemInterface.Member("GetSecret"), upstreamSession)
	var secret dbustypes.Secret
	if err := call.Store(&secret); err != nil {
		return dbustypes.Secret{}, dbustypes.ErrFailed(err)
	}
	return caller.sessions().ForClient(session, secret)
}

// Replaces the item's secret when the request is approved. An ignored write
// (ADR 0005) succeeds and writes nothing. Errors with AccessDenied when the
// request is denied or expires.
func (i *ItemHandler) SetSecret(msg dbus.Message, secret dbustypes.Secret) (dbusErr *dbus.Error) {
	rec := i.logger.Call("Item.SetSecret", slog.Any("item", dbustypes.PathOf(msg)))
	defer func() { rec.End(dbusErr) }()
	caller, release := i.startApprovalCaller(rec, msg)
	defer release()

	obj, dbusErr := caller.called(itemObjects{}, msg)
	if dbusErr != nil {
		return dbusErr
	}
	upstreamCall, send, dbusErr := caller.requireWrite(caller.itemInfo(obj))
	if !send {
		return dbusErr
	}

	upstreamSecret, dbusErr := caller.sessions().ForUpstream(secret)
	if dbusErr != nil {
		return dbusErr
	}
	call := i.callUpstream(upstreamCall, obj.Path, dbustypes.ItemInterface.Member("SetSecret"), upstreamSecret)
	if call.Err != nil {
		return dbustypes.ErrFailed(call.Err)
	}
	return nil
}
