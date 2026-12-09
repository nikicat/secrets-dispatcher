package proxy

import (
	"log/slog"

	"github.com/godbus/dbus/v5"
	"github.com/nikicat/secrets-dispatcher/internal/approval"
	dbustypes "github.com/nikicat/secrets-dispatcher/internal/dbus"
)

// Serves org.freedesktop.Secret.Service.
type Service struct {
	properties
}

// The one Service object at ServicePath.
type serviceObject struct{}

// Returns ServicePath for a call on the Service interface. Errors with
// UnknownInterface for any other interface.
func (serviceObject) object(_ dbus.Message, iface dbustypes.Interface) (dbus.ObjectPath, *dbus.Error) {
	if iface != dbustypes.ServiceInterface {
		return "", dbustypes.ErrInterfaceNotFound(iface)
	}
	return dbustypes.ServicePath, nil
}

// Opens a session for transferring secrets.
func (s *Service) OpenSession(msg dbus.Message, algorithm string, input dbus.Variant) (_ dbus.Variant, _ dbus.ObjectPath, dbusErr *dbus.Error) {
	rec := s.logger.Call("OpenSession", slog.String("algorithm", algorithm))
	defer func() { rec.End(dbusErr) }()

	output, sessionPath, err := s.sessions.Of(senderOf(msg)).Create(algorithm, input)
	if err != nil {
		return dbus.Variant{}, dbustypes.NoObject, dbustypes.AsDBusError(err)
	}
	rec.Add(slog.Any("session", sessionPath))
	return output, sessionPath, nil
}

// Returns the items whose attributes match the given ones.
func (s *Service) SearchItems(msg dbus.Message, attributes dbustypes.Attributes) (_, _ []dbus.ObjectPath, dbusErr *dbus.Error) {
	rec := s.logger.Call("SearchItems", slog.Any("attributes", attributes))
	defer func() { rec.End(dbusErr) }()

	upstreamCall, dbusErr := s.caller(rec, msg).passthrough(searchRequest(attributes))
	if dbusErr != nil {
		return nil, nil, dbusErr
	}
	call := s.callUpstream(upstreamCall, dbustypes.ServicePath, dbustypes.ServiceInterface.Member("SearchItems"), attributes)
	var unlocked, locked []dbus.ObjectPath
	if err := call.Store(&unlocked, &locked); err != nil {
		return nil, nil, dbustypes.ErrFailed(err)
	}
	rec.Add(slog.Int("unlocked_count", len(unlocked)), slog.Int("locked_count", len(locked)))
	return unlocked, locked, nil
}

// Returns the given items' secrets, encoded for the given session, when the one
// request for all of them is approved (ADR 0004). Errors with AccessDenied when
// it is denied or expires, and with NoSession when the session is unknown.
func (s *Service) GetSecrets(msg dbus.Message, items []dbus.ObjectPath, session dbus.ObjectPath) (_ map[dbus.ObjectPath]dbustypes.Secret, dbusErr *dbus.Error) {
	rec := s.logger.Call("GetSecrets", slog.Any("items", items))
	defer func() { rec.End(dbusErr) }()
	caller, release := s.startApprovalCaller(rec, msg)
	defer release()

	infos, dbusErr := caller.objectInfos(items)
	if dbusErr != nil {
		return nil, dbusErr
	}
	upstreamCall, dbusErr := caller.requireApproval(approval.GetSecretPayload{Objects: infos})
	if dbusErr != nil {
		return nil, dbusErr
	}

	upstreamSession, dbusErr := caller.sessions().Upstream(session)
	if dbusErr != nil {
		return nil, dbusErr
	}
	call := s.callUpstream(upstreamCall, dbustypes.ServicePath, dbustypes.ServiceInterface.Member("GetSecrets"), infos.Paths(), upstreamSession)
	var secrets map[dbus.ObjectPath]dbustypes.Secret
	if err := call.Store(&secrets); err != nil {
		return nil, dbustypes.ErrFailed(err)
	}
	for path, secret := range secrets {
		encoded, dbusErr := caller.sessions().ForClient(session, secret)
		if dbusErr != nil {
			return nil, dbusErr
		}
		secrets[path] = encoded
	}
	return secrets, nil
}

// Unlocks the given items and collections.
func (s *Service) Unlock(msg dbus.Message, objects []dbus.ObjectPath) (_ []dbus.ObjectPath, _ dbus.ObjectPath, dbusErr *dbus.Error) {
	rec := s.logger.Call("Unlock", slog.Any("objects", objects))
	defer func() { rec.End(dbusErr) }()

	caller := s.caller(rec, msg)
	infos, dbusErr := caller.objectInfos(objects)
	if dbusErr != nil {
		return nil, dbustypes.NoObject, dbusErr
	}
	upstreamCall, dbusErr := caller.passthrough(approval.RequestInfo{Payload: approval.UnlockPayload{Objects: infos}})
	if dbusErr != nil {
		return nil, dbustypes.NoObject, dbusErr
	}

	call := s.callUpstream(upstreamCall, dbustypes.ServicePath, dbustypes.ServiceInterface.Member("Unlock"), infos.Paths())
	var unlocked []dbus.ObjectPath
	var prompt dbus.ObjectPath
	if err := call.Store(&unlocked, &prompt); err != nil {
		return nil, dbustypes.NoObject, dbustypes.ErrFailed(err)
	}
	rec.Add(slog.Int("unlocked_count", len(unlocked)))
	return unlocked, prompt, nil
}

// Locks the given items and collections.
func (s *Service) Lock(msg dbus.Message, objects []dbus.ObjectPath) ([]dbus.ObjectPath, dbus.ObjectPath, *dbus.Error) {
	call := s.callUpstream(s.callContext(msg), dbustypes.ServicePath, dbustypes.ServiceInterface.Member("Lock"), objects)
	var locked []dbus.ObjectPath
	var prompt dbus.ObjectPath
	if err := call.Store(&locked, &prompt); err != nil {
		return nil, dbustypes.NoObject, dbustypes.ErrFailed(err)
	}

	return locked, prompt, nil
}

// Returns the collection with the given alias.
func (s *Service) ReadAlias(msg dbus.Message, name string) (collection dbus.ObjectPath, dbusErr *dbus.Error) {
	rec := s.logger.Call("ReadAlias", slog.String("alias", name))
	defer func() { rec.End(dbusErr) }()

	call := s.callUpstream(s.callContext(msg), dbustypes.ServicePath, dbustypes.ServiceInterface.Member("ReadAlias"), name)
	if err := call.Store(&collection); err != nil {
		return dbustypes.NoObject, dbustypes.ErrFailed(err)
	}
	rec.Add(slog.Any("collection", collection))
	return collection, nil
}

// Gives the given collection the given alias.
func (s *Service) SetAlias(msg dbus.Message, name string, collection dbus.ObjectPath) *dbus.Error {
	call := s.callUpstream(s.callContext(msg), dbustypes.ServicePath, dbustypes.ServiceInterface.Member("SetAlias"), name, collection)
	if call.Err != nil {
		return dbustypes.ErrFailed(call.Err)
	}
	return nil
}

// Creates a collection.
func (s *Service) CreateCollection(msg dbus.Message, properties map[string]dbus.Variant, alias string) (dbus.ObjectPath, dbus.ObjectPath, *dbus.Error) {
	call := s.callUpstream(s.callContext(msg), dbustypes.ServicePath, dbustypes.ServiceInterface.Member("CreateCollection"), properties, alias)
	var collection, prompt dbus.ObjectPath
	if err := call.Store(&collection, &prompt); err != nil {
		return dbustypes.NoObject, dbustypes.NoObject, dbustypes.ErrFailed(err)
	}

	return collection, prompt, nil
}

// The introspection XML of the Service object.
const serviceIntrospection = `<!DOCTYPE node PUBLIC "-//freedesktop//DTD D-BUS Object Introspection 1.0//EN"
"http://www.freedesktop.org/standards/dbus/1.0/introspect.dtd">
<node>
  <interface name="org.freedesktop.Secret.Service">
    <method name="OpenSession">
      <arg name="algorithm" type="s" direction="in"/>
      <arg name="input" type="v" direction="in"/>
      <arg name="output" type="v" direction="out"/>
      <arg name="result" type="o" direction="out"/>
    </method>
    <method name="CreateCollection">
      <arg name="properties" type="a{sv}" direction="in"/>
      <arg name="alias" type="s" direction="in"/>
      <arg name="collection" type="o" direction="out"/>
      <arg name="prompt" type="o" direction="out"/>
    </method>
    <method name="SearchItems">
      <arg name="attributes" type="a{ss}" direction="in"/>
      <arg name="unlocked" type="ao" direction="out"/>
      <arg name="locked" type="ao" direction="out"/>
    </method>
    <method name="Unlock">
      <arg name="objects" type="ao" direction="in"/>
      <arg name="unlocked" type="ao" direction="out"/>
      <arg name="prompt" type="o" direction="out"/>
    </method>
    <method name="Lock">
      <arg name="objects" type="ao" direction="in"/>
      <arg name="locked" type="ao" direction="out"/>
      <arg name="prompt" type="o" direction="out"/>
    </method>
    <method name="GetSecrets">
      <arg name="items" type="ao" direction="in"/>
      <arg name="session" type="o" direction="in"/>
      <arg name="secrets" type="a{o(oayays)}" direction="out"/>
    </method>
    <method name="ReadAlias">
      <arg name="name" type="s" direction="in"/>
      <arg name="collection" type="o" direction="out"/>
    </method>
    <method name="SetAlias">
      <arg name="name" type="s" direction="in"/>
      <arg name="collection" type="o" direction="in"/>
    </method>
    <property name="Collections" type="ao" access="read"/>
    <signal name="CollectionCreated">
      <arg name="collection" type="o"/>
    </signal>
    <signal name="CollectionDeleted">
      <arg name="collection" type="o"/>
    </signal>
    <signal name="CollectionChanged">
      <arg name="collection" type="o"/>
    </signal>
  </interface>
  <interface name="org.freedesktop.DBus.Properties">
    <method name="Get">
      <arg name="interface" type="s" direction="in"/>
      <arg name="property" type="s" direction="in"/>
      <arg name="value" type="v" direction="out"/>
    </method>
    <method name="GetAll">
      <arg name="interface" type="s" direction="in"/>
      <arg name="properties" type="a{sv}" direction="out"/>
    </method>
    <method name="Set">
      <arg name="interface" type="s" direction="in"/>
      <arg name="property" type="s" direction="in"/>
      <arg name="value" type="v" direction="in"/>
    </method>
  </interface>
  <interface name="org.freedesktop.DBus.Introspectable">
    <method name="Introspect">
      <arg name="xml" type="s" direction="out"/>
    </method>
  </interface>
</node>`

// Returns the request to search for items with the given attributes.
func searchRequest(attributes dbustypes.Attributes) approval.RequestInfo {
	return approval.RequestInfo{Payload: approval.SearchPayload{Attributes: attributes}}
}
