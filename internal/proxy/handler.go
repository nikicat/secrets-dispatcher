package proxy

import (
	"context"
	"errors"
	"log/slog"

	"github.com/godbus/dbus/v5"
	"github.com/nikicat/secrets-dispatcher/internal/approval"
	dbustypes "github.com/nikicat/secrets-dispatcher/internal/dbus"
	"github.com/nikicat/secrets-dispatcher/internal/logging"
	"github.com/nikicat/secrets-dispatcher/internal/sender"
)

// The part of a handler that exists before its buses are connected.
type handlerBase struct {
	logger       *logging.Logger
	approval     *approval.Manager
	slowUpstream SlowUpstream
}

type handler struct {
	handlerBase
	// Reaches the real Secret Service, on the session bus or a private bus.
	backendConn *dbus.Conn
	sessions    *SessionManager
	tracker     *clientTracker
	resolver    *SenderInfoResolver
}

// Stops tracking clients, closes the backend sessions and closes the backend
// connection.
func (h *handler) close(ctx context.Context) {
	h.tracker.close()
	h.sessions.CloseAll(ctx)
	h.backendConn.Close()
}

// Returns the context of an upstream call made for the given message outside
// any approval request. The message's sender is resolved only if the call is
// slow.
func (h *handler) callContext(msg dbus.Message) UpstreamCallContext {
	sender := senderOf(msg)
	return SenderCall(func() approval.SenderInfo { return h.resolver.Resolve(sender) })
}

// Calls the given method, qualified by its interface, on the upstream object
// at the given path. A call that outlasts the slow-upstream threshold is
// reported with the caller and request that the call context names.
func (h *handler) callUpstream(ctx UpstreamCallContext, path dbus.ObjectPath, method string, args ...any) *dbus.Call {
	obj := h.backendConn.Object(dbustypes.BusName, path)
	return WithSlowNotify(h.slowUpstream, ctx, func() *dbus.Call { return obj.Call(method, 0, args...) })
}

// Returns the given property, qualified by its interface, of the upstream
// object at the given path, and reports a slow call as callUpstream does.
func (h *handler) getProperty(ctx UpstreamCallContext, path dbus.ObjectPath, property string) (dbus.Variant, error) {
	obj := h.backendConn.Object(dbustypes.BusName, path)
	type propResult struct {
		v   dbus.Variant
		err error
	}
	r := WithSlowNotify(h.slowUpstream, ctx, func() propResult {
		v, err := obj.GetProperty(property)
		return propResult{v, err}
	})
	return r.v, r.err
}

// The client behind one call, with its sender resolved.
type caller struct {
	h      *handler
	name   sender.UniqueName
	sender approval.SenderInfo
	rec    *logging.Call
}

// Returns the caller of the given message, and starts the record of its call
// of the given method with the given arguments.
func (h *handler) startCall(msg dbus.Message, method string, args ...slog.Attr) caller {
	name := senderOf(msg)
	return caller{h: h, name: name, sender: h.resolver.Resolve(name), rec: h.logger.Call(method, args...)}
}

// Ends the call's record with the error that the call replies with.
func (c caller) end(reply *dbus.Error) { c.rec.End(reply) }

// Returns the sessions that the caller opened.
func (c caller) sessions() ClientSessions { return c.h.sessions.Of(c.name) }

// Returns the given upstream item with its label and attributes. Both are empty
// when the backend gives either with the wrong type, which is logged.
func (c caller) itemInfo(obj approval.SecretObject) approval.SecretObject {
	props := make(map[string]dbus.Variant, 2)
	for _, property := range []string{dbustypes.ItemLabel, dbustypes.ItemAttributes} {
		if v, err := c.h.getProperty(ResolvedSenderCall(c.sender), obj.Path, property); err == nil {
			props[property] = v
		}
	}
	info, err := obj.WithProperties(props)
	if err != nil {
		c.h.logger.Warn("backend item has a mistyped property", "path", obj.Path, "error", err)
		return obj
	}
	return info
}

// Returns the given upstream collection with its label.
func (c caller) collectionInfo(obj approval.SecretObject) approval.SecretObject {
	if v, err := c.h.getProperty(ResolvedSenderCall(c.sender), obj.Path, dbustypes.CollectionLabel); err == nil {
		obj.Label, _ = v.Value().(string)
	}
	return obj
}

// Returns the upstream item or collection at a path that a client passed as an
// argument. The path may name anything. Errors with NoSuchObject when
// itemObjects refuses an item path, and as resolve does.
func (c caller) objectInfo(path dbus.ObjectPath) (approval.SecretObject, *dbus.Error) {
	describe := c.itemInfo
	p, ok := itemObjects{}.parse(path)
	if !ok {
		if _, item := dbustypes.ParseItemPath(path); item {
			return approval.SecretObject{}, dbustypes.ErrObjectNotFound(path)
		}
		if p, ok = (collectionObjects{}).parse(path); !ok {
			return c.collectionInfo(approval.SecretObject{Path: path}), nil
		}
		describe = c.collectionInfo
	}
	obj, dbusErr := c.resolve(p)
	if dbusErr != nil {
		return approval.SecretObject{}, dbusErr
	}
	return describe(obj), nil
}

// Returns the upstream objects at the given paths, each as objectInfo gives it.
// A collection named by an alias comes under its own path, which the call sends
// upstream (ARCHITECTURE.md, "How a request is decided"). Errors as objectInfo
// does for the first path it refuses.
func (c caller) objectInfos(paths []dbus.ObjectPath) (approval.SecretObjects, *dbus.Error) {
	objs := make(approval.SecretObjects, len(paths))
	for i, path := range paths {
		obj, dbusErr := c.objectInfo(path)
		if dbusErr != nil {
			return nil, dbusErr
		}
		objs[i] = obj
	}
	return objs, nil
}

// Returns the object under its collection's own path. An alias is resolved
// through the backend's ReadAlias (ARCHITECTURE.md, "How a request is decided").
// Errors with NoSuchObject when the alias names no collection.
func (c caller) resolve(p secretPath) (approval.SecretObject, *dbus.Error) {
	if !p.collection.Alias {
		return approval.SecretObject{Path: p.path, Collection: &p.collection.Name}, nil
	}
	call := c.h.callUpstream(ResolvedSenderCall(c.sender), dbustypes.ServicePath, dbustypes.ServiceInterface.Member("ReadAlias"), string(p.collection.Name))
	var target dbus.ObjectPath
	if err := call.Store(&target); err != nil {
		return approval.SecretObject{}, dbustypes.ErrFailed(err)
	}
	// ReadAlias gives NoObject for an alias that names no collection.
	ref, ok := dbustypes.ParseCollectionPath(target)
	if !ok || ref.Alias {
		return approval.SecretObject{}, dbustypes.ErrObjectNotFound(p.path)
	}
	return approval.SecretObject{Path: target, Collection: &ref.Name}, nil
}

// Returns the called object of the given set, resolved as resolve does. Errors
// with NoSuchObject when the set does not hold it, and as resolve does.
func (c caller) called(set pathSet[secretPath], msg dbus.Message) (approval.SecretObject, *dbus.Error) {
	p, dbusErr := calledIn(set, msg)
	if dbusErr != nil {
		return approval.SecretObject{}, dbusErr
	}
	return c.resolve(p)
}

// Lets the call's sender make the given request, which reveals no secret,
// without a prompt (ADR 0018), as approval.Manager.Passthrough does, and adds
// the request to the call's record. Returns the context of the upstream call
// that the request is for. Errors with AccessDenied when a deny or ignore rule
// matches.
func (c caller) passthrough(info approval.RequestInfo) (UpstreamCallContext, *dbus.Error) {
	info.SenderInfo = c.sender
	id, err := c.h.approval.Passthrough(info)
	c.rec.Request(id)
	if err != nil {
		return nil, dbustypes.ErrAccessDenied(err.Error())
	}
	return RequestCall(info), nil
}

// The caller of a call that opens an approval request. Its context ends when the
// client disconnects, and that cancels the request.
type approvalCaller struct {
	caller
	ctx     context.Context
	release func()
}

// Returns the approval caller of the given message, and starts its call as
// startCall does.
func (h *handler) startApprovalCall(msg dbus.Message, method string, args ...slog.Attr) approvalCaller {
	c := h.startCall(msg, method, args...)
	ctx, release := h.tracker.contextForSender(context.Background(), c.name)
	return approvalCaller{caller: c, ctx: ctx, release: release}
}

// Ends the caller's context, then the call's record as caller.end does.
func (c approvalCaller) end(reply *dbus.Error) {
	c.release()
	c.caller.end(reply)
}

// Requires the call's sender to get the user's approval of the given request,
// as approval.Manager.RequireApproval does. Returns the context of the
// upstream call that the request is for. Errors with AccessDenied when the
// request is refused.
func (c approvalCaller) requireApproval(payload approval.Payload) (UpstreamCallContext, *dbus.Error) {
	info := approval.RequestInfo{SenderInfo: c.sender, Payload: payload}
	prompted, err := c.approve(info)
	return upstreamCallFor(info, prompted, err)
}

// Requires approval of a write of the given item, as requireApproval does.
// Reports whether to send the write upstream. An ignore rule drops the write
// (ADR 0005): send is false with no error, so that the call succeeds, and the
// call's record records it as ignored.
func (c approvalCaller) requireWrite(item approval.SecretObject) (call UpstreamCallContext, send bool, dbusErr *dbus.Error) {
	info := approval.RequestInfo{SenderInfo: c.sender, Payload: approval.WritePayload{Object: item}}
	prompted, err := c.approve(info)
	if errors.Is(err, approval.ErrIgnored) {
		c.rec.Ignore()
		return nil, false, nil
	}
	call, dbusErr = upstreamCallFor(info, prompted, err)
	return call, dbusErr == nil, dbusErr
}

// Runs approval.Manager.RequireApproval on info, and adds the request to the
// call's record.
func (c approvalCaller) approve(info approval.RequestInfo) (prompted bool, err error) {
	id, prompted, err := c.h.approval.RequireApproval(c.ctx, info)
	c.rec.Request(id)
	return prompted, err
}

// Returns the context of the upstream call that an approved request is for.
// Errors with AccessDenied when err refused the request.
func upstreamCallFor(info approval.RequestInfo, prompted bool, err error) (UpstreamCallContext, *dbus.Error) {
	if err != nil {
		return nil, dbustypes.ErrAccessDenied(err.Error())
	}
	if prompted {
		return PromptedCall(info), nil
	}
	return RequestCall(info), nil
}

// An upstream collection or item as the client's path names it.
type secretPath struct {
	path       dbus.ObjectPath
	collection dbustypes.CollectionRef
}

// Serves org.freedesktop.DBus.Properties by forwarding each call upstream, to
// the object that servedObjects picks.
type properties struct {
	*handler
	servedObjects
}

// The upstream objects that one handler type serves.
type servedObjects interface {
	// Returns the path of the upstream object that a call on the given
	// interface addresses. Errors with the D-Bus error to reply with when the
	// handler does not serve that object.
	object(msg dbus.Message, iface dbustypes.Interface) (dbus.ObjectPath, *dbus.Error)
}

// Upstream objects that their path alone picks out, whatever the interface.
type pathSet[T any] interface {
	// Returns the object at the given path, or false when the set does not
	// hold it.
	parse(path dbus.ObjectPath) (T, bool)
}

// Returns the called object. Errors with NoSuchObject when the given set does
// not hold it.
func calledIn[T any](set pathSet[T], msg dbus.Message) (T, *dbus.Error) {
	path := dbustypes.PathOf(msg)
	obj, ok := set.parse(path)
	if !ok {
		var none T
		return none, dbustypes.ErrObjectNotFound(path)
	}
	return obj, nil
}

func (p properties) Get(msg dbus.Message, iface, property string) (dbus.Variant, *dbus.Error) {
	called := dbustypes.Interface(iface)
	path, dbusErr := p.object(msg, called)
	if dbusErr != nil {
		return dbus.Variant{}, dbusErr
	}
	v, err := p.getProperty(p.callContext(msg), path, called.Member(property))
	if err != nil {
		return dbus.Variant{}, dbustypes.ErrFailed(err)
	}
	return v, nil
}

func (p properties) GetAll(msg dbus.Message, iface string) (map[string]dbus.Variant, *dbus.Error) {
	path, dbusErr := p.object(msg, dbustypes.Interface(iface))
	if dbusErr != nil {
		return nil, dbusErr
	}
	call := p.callUpstream(p.callContext(msg), path, dbustypes.PropertiesInterface.Member("GetAll"), iface)
	var props map[string]dbus.Variant
	if err := call.Store(&props); err != nil {
		return nil, dbustypes.ErrFailed(err)
	}
	return props, nil
}

func (p properties) Set(msg dbus.Message, iface, property string, value dbus.Variant) *dbus.Error {
	path, dbusErr := p.object(msg, dbustypes.Interface(iface))
	if dbusErr != nil {
		return dbusErr
	}
	call := p.callUpstream(p.callContext(msg), path, dbustypes.PropertiesInterface.Member("Set"), iface, property, value)
	if call.Err != nil {
		return dbustypes.ErrFailed(call.Err)
	}
	return nil
}
