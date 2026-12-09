package approval

import (
	"fmt"
	"maps"
	"slices"

	"github.com/godbus/dbus/v5"

	dbustypes "github.com/nikicat/secrets-dispatcher/internal/dbus"
	"github.com/nikicat/secrets-dispatcher/internal/strs"
)

// The data that only one kind of request carries, and what the shared code
// asks of it (ADR 0015).
type Payload interface {
	Type() RequestType
	// Returns the request's summary, at most maxSummaryRunes long (ADR 0016).
	Summary() string
	// Returns the request's description, at most maxDescriptionLines lines (ADR 0016).
	Description() string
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

// The most characters of a summary (ADR 0016).
const maxSummaryRunes = 80

// Returns s as one line, cut to maxSummaryRunes.
func summaryLine(s string) string { return strs.Truncate(strs.OneLine(s), maxSummaryRunes) }

// Checks whether summaryLine cuts s.
func summaryCuts(s string) bool { return summaryLine(s) != strs.OneLine(s) }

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

// Returns the label of the one object, or the number of objects, or "" for
// none.
func (s SecretObjects) summary() string {
	switch len(s) {
	case 0:
		return ""
	case 1:
		return summaryLine(s[0].DisplayLabel())
	}
	return fmt.Sprintf("%d items", len(s))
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

// What a get_secret request reads.
type GetSecretPayload struct {
	Objects SecretObjects `json:"objects"`
}

func (GetSecretPayload) Type() RequestType        { return RequestTypeGetSecret }
func (GetSecretPayload) shown() ShownFields       { return nil }
func (p GetSecretPayload) Summary() string        { return p.Objects.summary() }
func (GetSecretPayload) Operation() OperationName { return OperationSecretRead }
func (p GetSecretPayload) Params() Params         { return p.Objects.params() }

// What an unlock request unlocks.
type UnlockPayload struct {
	Objects SecretObjects `json:"objects"`
}

func (UnlockPayload) Type() RequestType        { return RequestTypeUnlock }
func (UnlockPayload) shown() ShownFields       { return nil }
func (p UnlockPayload) Summary() string        { return p.Objects.summary() }
func (UnlockPayload) Operation() OperationName { return OperationSecretUnlock }
func (p UnlockPayload) Params() Params         { return p.Objects.params() }

// The item that a write request creates or changes. Each write asks, since it
// changes the keyring (ADR 0004).
type WritePayload struct {
	Object SecretObject `json:"object"`
}

func (WritePayload) Type() RequestType        { return RequestTypeWrite }
func (WritePayload) shown() ShownFields       { return nil }
func (p WritePayload) Summary() string        { return summaryLine(p.Object.DisplayLabel()) }
func (WritePayload) Operation() OperationName { return OperationSecretWrite }
func (p WritePayload) Params() Params         { return p.objects().params() }
func (p WritePayload) objects() SecretObjects { return SecretObjects{p.Object} }

// The item or collection that a delete request deletes. Each delete asks,
// since it changes the keyring (ADR 0004).
type DeletePayload struct {
	Object SecretObject `json:"object"`
}

func (DeletePayload) Type() RequestType        { return RequestTypeDelete }
func (DeletePayload) shown() ShownFields       { return nil }
func (p DeletePayload) Summary() string        { return summaryLine(p.Object.DisplayLabel()) }
func (DeletePayload) Operation() OperationName { return OperationSecretDelete }
func (p DeletePayload) Params() Params         { return p.objects().params() }
func (p DeletePayload) objects() SecretObjects { return SecretObjects{p.Object} }

// What a search request searches for.
type SearchPayload struct {
	Attributes dbustypes.Attributes `json:"attributes,omitempty"`
}

func (SearchPayload) Type() RequestType  { return RequestTypeSearch }
func (SearchPayload) shown() ShownFields { return nil }

// Returns the attributes searched for, or "all" when there are none.
func (p SearchPayload) Summary() string {
	if len(p.Attributes) == 0 {
		return "all"
	}
	return summaryLine(p.Attributes.String())
}

func (SearchPayload) Operation() OperationName { return OperationSecretSearch }

// Returns one parameter per attribute searched for.
func (p SearchPayload) Params() Params {
	var ps Params
	for _, k := range slices.Sorted(maps.Keys(p.Attributes)) {
		ps = append(ps, Param{Name: AttributeParam(k), Values: []string{p.Attributes[k]}})
	}
	return ps
}

// The key that an ssh_sign request signs with, and the host it is for.
type SSHSignPayload struct {
	Fingerprint string `json:"fingerprint"`
	Comment     string `json:"comment,omitempty"`
	// The host the client connects to. Empty when unknown.
	Destination string `json:"destination,omitempty"`
}

func (SSHSignPayload) Type() RequestType  { return RequestTypeSSHSign }
func (SSHSignPayload) shown() ShownFields { return nil }

// Returns the key's comment, or else its fingerprint, and the host when known.
func (p SSHSignPayload) Summary() string {
	key := p.Comment
	if key == "" {
		key = p.Fingerprint
	}
	if p.Destination != "" {
		return summaryLine(key + " → " + p.Destination)
	}
	return summaryLine(key)
}

func (SSHSignPayload) Operation() OperationName { return OperationSSHSign }

// Returns the key's fingerprint and the host, empty when unknown.
func (p SSHSignPayload) Params() Params {
	return Params{{Name: ParamKey, Values: []string{p.Fingerprint}}, {Name: ParamHost, Values: []string{p.Destination}}}
}
