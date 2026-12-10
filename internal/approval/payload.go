package approval

import (
	"maps"
	"slices"

	"github.com/godbus/dbus/v5"

	dbustypes "github.com/nikicat/secrets-dispatcher/internal/dbus"
)

// The data that only one kind of request carries, and what the shared code
// asks of it (ADR 0015).
type Payload interface {
	Type() RequestType
	// Returns what the request does (ADR 0021).
	Action() Action
	// Returns the full name of what the request acts on. Zero when it names
	// nothing, such as a search for every item.
	Target() TargetName
	// Returns the lines besides the action and the target that decide the
	// request's answer.
	Description() Description
	// Returns the operation that the request performs (ADR 0020). Empty for an
	// HTTP request that runs no operation (ADR 0019).
	Operation() OperationName
	// Returns the values of the operation's parameters that rules match
	// (ADR 0020).
	Params() Params
	// Returns the fields that the approval shows besides the parameters
	// (ADR 0019).
	shown() ShownFields
}

// One Secret Service object that a request is about: an item, or a collection.
type SecretObject struct {
	Path dbus.ObjectPath `json:"path"`
	// The collection that the object is or lies in, never an alias. Nil when a
	// path that a client passed names no collection.
	Collection *dbustypes.CollectionName `json:"collection,omitempty"`
	Label      string                    `json:"label"`
	Attributes dbustypes.Attributes      `json:"attributes,omitempty"`
}

// Returns the object's label, or its path when it has no label.
func (o SecretObject) DisplayLabel() string {
	if o.Label != "" {
		return o.Label
	}
	return string(o.Path)
}

// Returns the object with the label and attributes that the given item
// property dict holds. Errors when a property has the wrong type.
func (o SecretObject) WithProperties(props map[string]dbus.Variant) (SecretObject, error) {
	p, err := dbustypes.ParseItemProperties(props)
	if err != nil {
		return SecretObject{}, err
	}
	o.Label, o.Attributes = p.Label, p.Attributes
	return o, nil
}

// The objects of one Secret Service request.
type SecretObjects []SecretObject

// Returns the path of each object.
func (s SecretObjects) Paths() []dbus.ObjectPath {
	paths := make([]dbus.ObjectPath, len(s))
	for i, o := range s {
		paths[i] = o.Path
	}
	return paths
}

// Returns the item, the collection, the label and each attribute, with one
// value per object, so that a rule's every and any reach each object
// (ADR 0005). An object outside any collection, or without an attribute that
// another object has, gives the empty string.
func (s SecretObjects) params() Params {
	if len(s) == 0 {
		return nil
	}
	ps := Params{{Name: ParamItem}, {Name: ParamCollection}, {Name: ParamLabel}}
	var keys []string
	for _, o := range s {
		for k := range o.Attributes {
			if !slices.Contains(keys, k) {
				keys = append(keys, k)
			}
		}
	}
	slices.Sort(keys)
	for _, k := range keys {
		ps = append(ps, Param{Name: AttributeParam(k)})
	}
	for _, o := range s {
		var collection string
		if o.Collection != nil {
			collection = string(*o.Collection)
		}
		ps[0].Values = append(ps[0].Values, string(o.Path))
		ps[1].Values = append(ps[1].Values, collection)
		ps[2].Values = append(ps[2].Values, o.Label)
		for i, k := range keys {
			ps[3+i].Values = append(ps[3+i].Values, o.Attributes[k])
		}
	}
	return ps
}

var _ Payload = GetSecretPayload{}

// What a get_secret request reads.
type GetSecretPayload struct {
	Objects SecretObjects `json:"objects"`
}

func (GetSecretPayload) Type() RequestType        { return RequestTypeGetSecret }
func (GetSecretPayload) shown() ShownFields       { return nil }
func (GetSecretPayload) Operation() OperationName { return OperationSecretRead }
func (p GetSecretPayload) Params() Params         { return p.Objects.params() }

var _ Payload = UnlockPayload{}

// What an unlock request unlocks.
type UnlockPayload struct {
	Objects SecretObjects `json:"objects"`
}

func (UnlockPayload) Type() RequestType        { return RequestTypeUnlock }
func (UnlockPayload) shown() ShownFields       { return nil }
func (UnlockPayload) Operation() OperationName { return OperationSecretUnlock }
func (p UnlockPayload) Params() Params         { return p.Objects.params() }

var _ Payload = WritePayload{}

// The item that a write request creates or changes. Each write asks, since it
// changes the keyring (ADR 0004).
type WritePayload struct {
	Object SecretObject `json:"object"`
}

func (WritePayload) Type() RequestType        { return RequestTypeWrite }
func (WritePayload) shown() ShownFields       { return nil }
func (WritePayload) Operation() OperationName { return OperationSecretWrite }
func (p WritePayload) Params() Params         { return p.objects().params() }
func (p WritePayload) objects() SecretObjects { return SecretObjects{p.Object} }

var _ Payload = DeletePayload{}

// The item or collection that a delete request deletes. Each delete asks,
// since it changes the keyring (ADR 0004).
type DeletePayload struct {
	Object SecretObject `json:"object"`
}

func (DeletePayload) Type() RequestType        { return RequestTypeDelete }
func (DeletePayload) shown() ShownFields       { return nil }
func (DeletePayload) Operation() OperationName { return OperationSecretDelete }
func (p DeletePayload) Params() Params         { return p.objects().params() }
func (p DeletePayload) objects() SecretObjects { return SecretObjects{p.Object} }

var _ Payload = SearchPayload{}

// What a search request searches for.
type SearchPayload struct {
	Attributes dbustypes.Attributes `json:"attributes,omitempty"`
}

func (SearchPayload) Type() RequestType  { return RequestTypeSearch }
func (SearchPayload) shown() ShownFields { return nil }

func (SearchPayload) Operation() OperationName { return OperationSecretSearch }

// Returns one parameter per attribute searched for.
func (p SearchPayload) Params() Params {
	var ps Params
	for _, k := range slices.Sorted(maps.Keys(p.Attributes)) {
		ps = append(ps, Param{Name: AttributeParam(k), Values: []string{p.Attributes[k]}})
	}
	return ps
}

var _ Payload = SSHSignPayload{}

// The key that an ssh_sign request signs with, and the host it is for.
type SSHSignPayload struct {
	Fingerprint string `json:"fingerprint"`
	Comment     string `json:"comment,omitempty"`
	// The host the client connects to. Empty when unknown.
	Destination string `json:"destination,omitempty"`
}

func (SSHSignPayload) Type() RequestType  { return RequestTypeSSHSign }
func (SSHSignPayload) shown() ShownFields { return nil }

func (SSHSignPayload) Operation() OperationName { return OperationSSHSign }

// Returns the key's fingerprint and the host, empty when unknown.
func (p SSHSignPayload) Params() Params {
	return Params{{Name: ParamKey, Values: []string{p.Fingerprint}}, {Name: ParamHost, Values: []string{p.Destination}}}
}
