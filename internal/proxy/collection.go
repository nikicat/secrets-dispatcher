package proxy

import (
	"log/slog"

	"github.com/godbus/dbus/v5"
	"github.com/nikicat/secrets-dispatcher/internal/approval"
	dbustypes "github.com/nikicat/secrets-dispatcher/internal/dbus"
)

// Serves org.freedesktop.Secret.Collection.
type CollectionHandler struct {
	*handler
}

// Collections, by their name or by an alias.
type collectionObjects struct{}

func (collectionObjects) parse(path dbus.ObjectPath) (secretPath, bool) {
	ref, ok := dbustypes.ParseCollectionPath(path)
	return secretPath{path, ref}, ok
}

// Collections and the items in them. godbus takes one handler for each path
// and interface, so the Properties calls on both go to one handler.
type collectionTree struct{}

func (collectionTree) parse(path dbus.ObjectPath) (secretPath, bool) {
	if obj, ok := (collectionObjects{}).parse(path); ok {
		return obj, true
	}
	return itemObjects{}.parse(path)
}

func (t collectionTree) object(msg dbus.Message, _ dbustypes.Interface) (dbus.ObjectPath, *dbus.Error) {
	obj, dbusErr := calledIn(t, msg)
	return obj.path, dbusErr
}

// Deletes the collection when the request is approved. Errors with AccessDenied
// when it is denied or expires.
func (c *CollectionHandler) Delete(msg dbus.Message) (prompt dbus.ObjectPath, dbusErr *dbus.Error) {
	rec := c.logger.Call("Collection.Delete", slog.Any("collection", dbustypes.PathOf(msg)))
	defer func() { rec.End(dbusErr) }()
	caller, release := c.startApprovalCaller(msg)
	defer release()

	obj, dbusErr := caller.called(collectionObjects{}, msg)
	if dbusErr != nil {
		return dbustypes.NoObject, dbusErr
	}
	upstreamCall, dbusErr := caller.requireApproval(approval.DeletePayload{Object: caller.collectionInfo(obj)})
	if dbusErr != nil {
		return dbustypes.NoObject, dbusErr
	}

	call := c.callUpstream(upstreamCall, obj.Path, dbustypes.CollectionInterface.Member("Delete"))
	if err := call.Store(&prompt); err != nil {
		return dbustypes.NoObject, dbustypes.ErrFailed(err)
	}
	return prompt, nil
}

// Returns the items in the collection whose attributes match the given ones.
func (c *CollectionHandler) SearchItems(msg dbus.Message, attributes map[string]string) (_ []dbus.ObjectPath, dbusErr *dbus.Error) {
	rec := c.logger.Call("Collection.SearchItems", slog.Any("collection", dbustypes.PathOf(msg)), slog.Any("attributes", attributes))
	defer func() { rec.End(dbusErr) }()

	obj, dbusErr := calledIn(collectionObjects{}, msg)
	if dbusErr != nil {
		return nil, dbusErr
	}
	upstreamCall, dbusErr := c.caller(msg).passthrough(searchRequest(attributes))
	if dbusErr != nil {
		return nil, dbusErr
	}

	call := c.callUpstream(upstreamCall, obj.path, dbustypes.CollectionInterface.Member("SearchItems"), attributes)
	var results []dbus.ObjectPath
	if err := call.Store(&results); err != nil {
		return nil, dbustypes.ErrFailed(err)
	}
	rec.Add(slog.Int("count", len(results)))
	return results, nil
}

// Creates an item in the collection when the request is approved. An ignored
// write (ADR 0005) succeeds with no item and writes nothing. Errors with
// InvalidArgs on a mistyped property, AccessDenied on a denied or expired request.
func (c *CollectionHandler) CreateItem(msg dbus.Message, properties map[string]dbus.Variant, secret dbustypes.Secret, replace bool) (item, prompt dbus.ObjectPath, dbusErr *dbus.Error) {
	rec := c.logger.Call("Collection.CreateItem", slog.Any("collection", dbustypes.PathOf(msg)))
	defer func() { rec.End(dbusErr) }()
	caller, release := c.startApprovalCaller(msg)
	defer release()

	obj, dbusErr := caller.called(collectionObjects{}, msg)
	if dbusErr != nil {
		return dbustypes.NoObject, dbustypes.NoObject, dbusErr
	}
	itemInfo, err := obj.WithProperties(properties)
	if err != nil {
		return dbustypes.NoObject, dbustypes.NoObject, dbustypes.AsDBusError(err)
	}
	upstreamCall, send, dbusErr := caller.requireWrite(itemInfo, rec)
	if !send {
		return dbustypes.NoObject, dbustypes.NoObject, dbusErr
	}

	upstreamSecret, ok := c.sessions.ForUpstream(secret)
	if !ok {
		return dbustypes.NoObject, dbustypes.NoObject, dbustypes.ErrSessionNotFound(secret.Session)
	}
	call := c.callUpstream(upstreamCall, obj.Path, dbustypes.CollectionInterface.Member("CreateItem"), properties, upstreamSecret, replace)
	if err := call.Store(&item, &prompt); err != nil {
		return dbustypes.NoObject, dbustypes.NoObject, dbustypes.ErrFailed(err)
	}

	// Cache the new item path so immediate read-back (e.g., gh verification) is auto-approved.
	c.approval.CacheItemForSender(caller.sender, item)
	rec.Add(slog.Any("item", item))
	return item, prompt, nil
}
