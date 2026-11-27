package proxy

import (
	"context"
	"errors"

	"github.com/godbus/dbus/v5"
	"github.com/nikicat/secrets-dispatcher/internal/approval"
	dbustypes "github.com/nikicat/secrets-dispatcher/internal/dbus"
	"github.com/nikicat/secrets-dispatcher/internal/logging"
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
// Signature: Delete() -> (prompt ObjectPath)
func (i *ItemHandler) Delete(msg dbus.Message) (dbus.ObjectPath, *dbus.Error) {
	caller, release := i.startApprovalCaller(msg)
	defer release()

	obj, dbusErr := caller.called(itemObjects{}, msg)
	if dbusErr != nil {
		return dbustypes.NoObject, dbusErr
	}

	info := approval.RequestInfo{Items: []approval.ItemInfo{caller.itemInfo(obj)}, Type: approval.RequestTypeDelete}
	upstreamCall, err := caller.requireApproval(info)
	if err != nil {
		i.logger.LogItemDelete(caller.ctx, obj.path, logging.ResultDenied, err)
		return dbustypes.NoObject, dbustypes.ErrAccessDenied(err.Error())
	}

	call := i.callUpstream(upstreamCall, obj.path, dbustypes.ItemInterface.Member("Delete"))
	var prompt dbus.ObjectPath
	if err := call.Store(&prompt); err != nil {
		return dbustypes.NoObject, dbustypes.ErrFailed(err)
	}

	i.logger.LogItemDelete(context.Background(), obj.path, logging.ResultOK, nil)

	return prompt, nil
}

// Returns the item's secret, encoded for the given session, when the request is
// approved. Errors with AccessDenied when it is denied or expires, and with
// NoSession when the given session is unknown.
// Signature: GetSecret(session ObjectPath) -> (secret Secret)
func (i *ItemHandler) GetSecret(msg dbus.Message, session dbus.ObjectPath) (dbustypes.Secret, *dbus.Error) {
	caller, release := i.startApprovalCaller(msg)
	defer release()

	obj, dbusErr := caller.called(itemObjects{}, msg)
	if dbusErr != nil {
		return dbustypes.Secret{}, dbusErr
	}

	info := approval.RequestInfo{Items: []approval.ItemInfo{caller.itemInfo(obj)}, Session: session, Type: approval.RequestTypeGetSecret}
	upstreamCall, err := caller.requireApproval(info)
	if err != nil {
		i.logger.LogItemGetSecret(caller.ctx, obj.path, logging.ResultDenied, err)
		return dbustypes.Secret{}, dbustypes.ErrAccessDenied(err.Error())
	}

	upstreamSession, ok := i.sessions.UpstreamSession(session)
	if !ok {
		i.logger.LogItemGetSecret(context.Background(), obj.path, logging.ResultError, dbustypes.ErrSessionNotFound(string(session)))
		return dbustypes.Secret{}, dbustypes.ErrSessionNotFound(string(session))
	}

	call := i.callUpstream(upstreamCall, obj.path, dbustypes.ItemInterface.Member("GetSecret"), upstreamSession)
	var secret dbustypes.Secret
	if err := call.Store(&secret); err != nil {
		i.logger.LogItemGetSecret(context.Background(), obj.path, logging.ResultError, err)
		return dbustypes.Secret{}, dbustypes.ErrFailed(err)
	}

	encoded, err := i.sessions.ForClient(session, secret)
	if err != nil {
		i.logger.LogItemGetSecret(context.Background(), obj.path, logging.ResultError, err)
		return dbustypes.Secret{}, sessionSecretError(session, err)
	}

	i.logger.LogItemGetSecret(context.Background(), obj.path, logging.ResultOK, nil)
	return encoded, nil
}

// Replaces the item's secret when the request is approved. An ignored write
// (ADR 0005) succeeds and writes nothing. Errors with AccessDenied when the
// request is denied or expires.
// Signature: SetSecret(secret Secret)
func (i *ItemHandler) SetSecret(msg dbus.Message, secret dbustypes.Secret) *dbus.Error {
	caller, release := i.startApprovalCaller(msg)
	defer release()

	obj, dbusErr := caller.called(itemObjects{}, msg)
	if dbusErr != nil {
		return dbusErr
	}

	info := approval.RequestInfo{Items: []approval.ItemInfo{caller.itemInfo(obj)}, Session: secret.Session, Type: approval.RequestTypeWrite}
	upstreamCall, err := caller.requireApproval(info)
	if err != nil {
		if errors.Is(err, approval.ErrIgnored) {
			i.logger.LogItemSetSecret(caller.ctx, obj.path, logging.ResultIgnored, nil)
			return nil
		}
		i.logger.LogItemSetSecret(caller.ctx, obj.path, logging.ResultDenied, err)
		return dbustypes.ErrAccessDenied(err.Error())
	}

	upstreamSecret, err := i.sessions.ForUpstream(secret)
	if err != nil {
		i.logger.LogItemSetSecret(caller.ctx, obj.path, logging.ResultError, err)
		return sessionSecretError(secret.Session, err)
	}

	call := i.callUpstream(upstreamCall, obj.path, dbustypes.ItemInterface.Member("SetSecret"), upstreamSecret)
	if call.Err != nil {
		return dbustypes.ErrFailed(call.Err)
	}

	i.logger.LogItemSetSecret(context.Background(), obj.path, logging.ResultOK, nil)

	return nil
}
