package proxy

import (
	"log/slog"

	"github.com/nikicat/secrets-dispatcher/internal/approval"
	"github.com/nikicat/secrets-dispatcher/internal/dbus"
)

// Serves org.freedesktop.Secret.Collection.
type CollectionHandler struct {
	*handler
}

// Collections, by their name or by an alias.
type collectionObjects struct{}

func (collectionObjects) parse(path dbus.ObjectPath) (secretPath, bool) {
	ref, ok := dbus.ParseCollectionPath(path)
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

func (t collectionTree) object(msg dbus.Message, _ dbus.Interface) (dbus.ObjectPath, *dbus.Error) {
	obj, dbusErr := calledIn(t, msg)
	return obj.path, dbusErr
}

// Deletes the collection when the request is approved. Errors with AccessDenied
// when it is denied or expires.
func (c *CollectionHandler) Delete(msg dbus.Message) (prompt dbus.ObjectPath, dbusErr *dbus.Error) {
	caller := c.startApprovalCall(msg, "Collection.Delete", slog.Any("collection", dbus.PathOf(msg)))
	defer func() { caller.end(dbusErr) }()

	obj, dbusErr := caller.called(collectionObjects{}, msg)
	if dbusErr != nil {
		return dbus.NoObject, dbusErr
	}
	upstreamCall, dbusErr := caller.requireApproval(approval.DeletePayload{Object: caller.collectionInfo(obj)})
	if dbusErr != nil {
		return dbus.NoObject, dbusErr
	}

	call := c.callUpstream(upstreamCall, obj.Path, dbus.CollectionInterface.Member("Delete"))
	if err := call.Store(&prompt); err != nil {
		return dbus.NoObject, dbus.ErrFailed(err)
	}
	return prompt, nil
}

// Returns the items in the collection whose attributes match the given ones.
func (c *CollectionHandler) SearchItems(msg dbus.Message, attributes dbus.Attributes) (_ []dbus.ObjectPath, dbusErr *dbus.Error) {
	caller := c.startCall(msg, "Collection.SearchItems", slog.Any("collection", dbus.PathOf(msg)), slog.Any("attributes", attributes))
	defer func() { caller.end(dbusErr) }()

	obj, dbusErr := calledIn(collectionObjects{}, msg)
	if dbusErr != nil {
		return nil, dbusErr
	}
	upstreamCall, dbusErr := caller.passthrough(searchRequest(attributes))
	if dbusErr != nil {
		return nil, dbusErr
	}

	call := c.callUpstream(upstreamCall, obj.path, dbus.CollectionInterface.Member("SearchItems"), attributes)
	var results []dbus.ObjectPath
	if err := call.Store(&results); err != nil {
		return nil, dbus.ErrFailed(err)
	}
	caller.rec.Add(slog.Int("count", len(results)))
	return results, nil
}

// Creates an item in the collection when the request is approved. An ignored
// write (ADR 0005) succeeds with no item and writes nothing. Errors with
// InvalidArgs on a mistyped property, AccessDenied on a denied or expired request.
func (c *CollectionHandler) CreateItem(msg dbus.Message, properties map[string]dbus.Variant, secret dbus.Secret, replace bool) (item, prompt dbus.ObjectPath, dbusErr *dbus.Error) {
	caller := c.startApprovalCall(msg, "Collection.CreateItem", slog.Any("collection", dbus.PathOf(msg)))
	defer func() { caller.end(dbusErr) }()

	obj, dbusErr := caller.called(collectionObjects{}, msg)
	if dbusErr != nil {
		return dbus.NoObject, dbus.NoObject, dbusErr
	}
	itemInfo, err := obj.WithProperties(properties)
	if err != nil {
		return dbus.NoObject, dbus.NoObject, dbus.AsDBusError(err)
	}
	upstreamCall, send, dbusErr := caller.requireWrite(itemInfo)
	if !send {
		return dbus.NoObject, dbus.NoObject, dbusErr
	}

	upstreamSecret, dbusErr := caller.sessions().ForUpstream(secret)
	if dbusErr != nil {
		return dbus.NoObject, dbus.NoObject, dbusErr
	}
	call := c.callUpstream(upstreamCall, obj.Path, dbus.CollectionInterface.Member("CreateItem"), properties, upstreamSecret, replace)
	if err := call.Store(&item, &prompt); err != nil {
		return dbus.NoObject, dbus.NoObject, dbus.ErrFailed(err)
	}

	// A client that reads back the item it just created is not asked again.
	c.approval.CacheItemForSender(caller.sender, item)
	caller.rec.Add(slog.Any("item", item))
	return item, prompt, nil
}
