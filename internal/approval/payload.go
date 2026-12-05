package approval

import (
	"encoding/json"
	"fmt"
	"log/slog"
	"maps"
	"reflect"
	"slices"

	"github.com/godbus/dbus/v5"

	dbustypes "github.com/nikicat/secrets-dispatcher/internal/dbus"
)

// The data that only one kind of request carries, and what the shared code
// asks of it (ADR 0015).
type Payload interface {
	Type() RequestType
	// Returns one line of plain text that describes the request (ADR 0016).
	Summary() string
	// Returns plain text, which may span several lines, that describes the
	// request in full (ADR 0016).
	Description() string
	// Checks whether the matchers of r that read a request's payload match it
	// (ADR 0005). A rule that sets a matcher this kind lacks never matches it.
	matchedBy(r *TrustRule) bool
	// Returns the part of an auto-approve rule made from the request that this
	// kind decides (ADR 0004).
	autoApproveScope() PayloadScope
}

// The part of an auto-approve rule's scope that one kind of request decides.
type PayloadScope interface {
	// Checks whether the scope covers the given payload, which has the scope's
	// request type.
	covers(p Payload) bool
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

// Returns the label of the one object, or the number of objects, or "" for
// none.
func (s SecretObjects) summary() string {
	switch len(s) {
	case 0:
		return ""
	case 1:
		return s[0].DisplayLabel()
	}
	return fmt.Sprintf("%d items", len(s))
}

func (s SecretObjects) matchedBy(r *TrustRule) bool {
	return (r.Secret == nil || r.Secret.matches(s, r.Action)) && len(r.SearchAttributes) == 0
}

// Returns the scope of the first object's collection and attributes.
func (s SecretObjects) autoApproveScope() PayloadScope {
	var scope SecretScope
	if len(s) > 0 {
		if name := s[0].Collection; name != nil {
			scope.Collection = OnlyCollection(*name)
		}
		scope.Attributes = nonEmpty(s[0].Attributes)
	}
	return scope
}

// The payloads whose request names Secret Service objects.
type secretPayload interface {
	Payload
	objects() SecretObjects
}

// What a get_secret request reads.
type GetSecretPayload struct {
	Objects SecretObjects `json:"objects"`
}

func (GetSecretPayload) Type() RequestType                { return RequestTypeGetSecret }
func (p GetSecretPayload) Summary() string                { return p.Objects.summary() }
func (p GetSecretPayload) matchedBy(r *TrustRule) bool    { return p.Objects.matchedBy(r) }
func (p GetSecretPayload) autoApproveScope() PayloadScope { return p.Objects.autoApproveScope() }
func (p GetSecretPayload) objects() SecretObjects         { return p.Objects }

// What an unlock request unlocks.
type UnlockPayload struct {
	Objects SecretObjects `json:"objects"`
}

func (UnlockPayload) Type() RequestType                { return RequestTypeUnlock }
func (p UnlockPayload) Summary() string                { return p.Objects.summary() }
func (p UnlockPayload) matchedBy(r *TrustRule) bool    { return p.Objects.matchedBy(r) }
func (p UnlockPayload) autoApproveScope() PayloadScope { return p.Objects.autoApproveScope() }
func (p UnlockPayload) objects() SecretObjects         { return p.Objects }

// The item that a write request creates or changes. Each write asks, since it
// changes the keyring (ADR 0004).
type WritePayload struct {
	Object SecretObject `json:"object"`
}

func (WritePayload) Type() RequestType                { return RequestTypeWrite }
func (p WritePayload) Summary() string                { return p.Object.DisplayLabel() }
func (p WritePayload) matchedBy(r *TrustRule) bool    { return p.objects().matchedBy(r) }
func (p WritePayload) autoApproveScope() PayloadScope { return p.objects().autoApproveScope() }
func (p WritePayload) objects() SecretObjects         { return SecretObjects{p.Object} }

// The item or collection that a delete request deletes. Each delete asks,
// since it changes the keyring (ADR 0004).
type DeletePayload struct {
	Object SecretObject `json:"object"`
}

func (DeletePayload) Type() RequestType                { return RequestTypeDelete }
func (p DeletePayload) Summary() string                { return p.Object.DisplayLabel() }
func (p DeletePayload) matchedBy(r *TrustRule) bool    { return p.objects().matchedBy(r) }
func (p DeletePayload) autoApproveScope() PayloadScope { return p.objects().autoApproveScope() }
func (p DeletePayload) objects() SecretObjects         { return SecretObjects{p.Object} }

// The Secret Service objects that an auto-approve rule covers: those in its
// collection with its attributes. Like an approve trust rule, it must cover
// every object of a request (ADR 0005).
type SecretScope struct {
	Collection CollectionScope      `json:"collection,omitzero"`
	Attributes dbustypes.Attributes `json:"attributes,omitempty"`
}

// A request with no objects matches only a scope with no collection and no
// attributes.
// Returns the collection, left out for AnyCollection, and the attributes.
func (s SecretScope) LogValue() slog.Value {
	return slog.GroupValue(slog.Any("collection", s.Collection), slog.Any("attributes", s.Attributes))
}

func (s SecretScope) covers(p Payload) bool {
	objs := p.(secretPayload).objects()
	if len(objs) == 0 {
		return s.Collection == AnyCollection && len(s.Attributes) == 0
	}
	return !slices.ContainsFunc(objs, func(o SecretObject) bool {
		return !s.Collection.covers(o) || !o.Attributes.Contain(s.Attributes)
	})
}

// What a search request searches for.
type SearchPayload struct {
	Attributes dbustypes.Attributes `json:"attributes,omitempty"`
}

func (SearchPayload) Type() RequestType { return RequestTypeSearch }

// Returns the attributes searched for, or "all" when there are none.
func (p SearchPayload) Summary() string {
	if len(p.Attributes) == 0 {
		return "all"
	}
	return p.Attributes.String()
}

func (p SearchPayload) matchedBy(r *TrustRule) bool {
	return r.Secret == nil && attributesMatch(r.SearchAttributes, p.Attributes)
}

func (p SearchPayload) autoApproveScope() PayloadScope {
	return SearchScope{Attributes: nonEmpty(p.Attributes)}
}

// The searches that an auto-approve rule covers: those for at least its
// attributes.
type SearchScope struct {
	Attributes dbustypes.Attributes `json:"attributes,omitempty"`
}

func (s SearchScope) covers(p Payload) bool {
	return p.(SearchPayload).Attributes.Contain(s.Attributes)
}

// The key that an ssh_sign request signs with, and the host it is for.
type SSHSignPayload struct {
	Fingerprint string `json:"fingerprint"`
	Comment     string `json:"comment,omitempty"`
	// Nil when the client did not say.
	Destination *string `json:"destination,omitempty"`
}

func (SSHSignPayload) Type() RequestType { return RequestTypeSSHSign }

// Returns the key's comment, or else its fingerprint, and the host when known.
func (p SSHSignPayload) Summary() string {
	key := p.Comment
	if key == "" {
		key = p.Fingerprint
	}
	if p.Destination != nil {
		return key + " → " + *p.Destination
	}
	return key
}

func (SSHSignPayload) matchedBy(r *TrustRule) bool {
	return r.Secret == nil && len(r.SearchAttributes) == 0
}

func (p SSHSignPayload) autoApproveScope() PayloadScope {
	return SSHSignScope{Fingerprint: p.Fingerprint, Destination: p.Destination}
}

// The signatures that an auto-approve rule covers: by its key, for its host.
type SSHSignScope struct {
	Fingerprint string  `json:"fingerprint"`
	Destination *string `json:"destination,omitempty"`
}

func (s SSHSignScope) LogValue() slog.Value {
	attrs := []slog.Attr{slog.String("fingerprint", s.Fingerprint)}
	if s.Destination != nil {
		attrs = append(attrs, slog.String("destination", *s.Destination))
	}
	return slog.GroupValue(attrs...)
}

func (s SSHSignScope) covers(p Payload) bool {
	sign := p.(SSHSignPayload)
	return sign.Fingerprint == s.Fingerprint && reflect.DeepEqual(sign.Destination, s.Destination)
}

// The gpg_sign requests that an auto-approve rule covers: every one from its
// invoker.
type GPGSignScope struct{}

func (GPGSignScope) covers(Payload) bool { return true }

// The scope of a request type that this build does not know, kept as it was
// sent. It covers no request.
type otherScope json.RawMessage

func (otherScope) covers(Payload) bool { return false }

func (s otherScope) MarshalJSON() ([]byte, error) { return json.RawMessage(s).MarshalJSON() }

// Returns attrs, or nil when it is empty, so that scopes compare equal.
func nonEmpty(attrs dbustypes.Attributes) dbustypes.Attributes {
	if len(attrs) == 0 {
		return nil
	}
	return maps.Clone(attrs)
}
