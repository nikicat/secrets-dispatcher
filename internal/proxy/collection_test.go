package proxy

import (
	"testing"

	"github.com/godbus/dbus/v5"
	"github.com/stretchr/testify/assert"

	"github.com/nikicat/secrets-dispatcher/internal/approval"
	dbustypes "github.com/nikicat/secrets-dispatcher/internal/dbus"
)

// Returns the collection that the given set parses from the path, or the zero
// CollectionRef when the set does not hold the path.
func parsedCollection(t *testing.T, set pathSet[secretPath], path string) dbustypes.CollectionRef {
	t.Helper()
	obj, ok := set.parse(dbus.ObjectPath(path))
	if !ok {
		return dbustypes.CollectionRef{}
	}
	assert.Equal(t, dbus.ObjectPath(path), obj.path, "parse(%q) keeps the path", path)
	return obj.collection
}

func TestCollectionObjectsParse(t *testing.T) {
	tests := []struct {
		path string
		want dbustypes.CollectionRef
	}{
		// Collection paths
		{"/org/freedesktop/secrets/collection/default", dbustypes.CollectionRef{Name: "default"}},
		{"/org/freedesktop/secrets/collection/login", dbustypes.CollectionRef{Name: "login"}},

		// Alias paths
		{"/org/freedesktop/secrets/aliases/default", dbustypes.CollectionRef{Name: "default", Alias: true}},
		{"/org/freedesktop/secrets/aliases/login", dbustypes.CollectionRef{Name: "login", Alias: true}},

		// Item paths (not collections)
		{"/org/freedesktop/secrets/collection/default/item1", dbustypes.CollectionRef{}},
		{"/org/freedesktop/secrets/aliases/default/item1", dbustypes.CollectionRef{}},

		// Invalid paths
		{"/org/freedesktop/secrets/collection/", dbustypes.CollectionRef{}},
		{"/org/freedesktop/secrets/aliases/", dbustypes.CollectionRef{}},
		{"/org/freedesktop/secrets", dbustypes.CollectionRef{}},
		{"/org/freedesktop/secrets/other/foo", dbustypes.CollectionRef{}},
		{"/completely/different/path", dbustypes.CollectionRef{}},
	}

	for _, tc := range tests {
		assert.Equal(t, tc.want, parsedCollection(t, collectionObjects{}, tc.path), "collectionObjects.parse(%q)", tc.path)
	}
}

func TestItemObjectsParse(t *testing.T) {
	tests := []struct {
		path string
		want dbustypes.CollectionRef
	}{
		{"/org/freedesktop/secrets/collection/default/item1", dbustypes.CollectionRef{Name: "default"}},

		{"/org/freedesktop/secrets/collection/default/", dbustypes.CollectionRef{}},
		{"/org/freedesktop/secrets/collection//item1", dbustypes.CollectionRef{}},
		{"/org/freedesktop/secrets/collection/default/item1/x", dbustypes.CollectionRef{}},
		{"/org/freedesktop/secrets/aliases/default/item1", dbustypes.CollectionRef{}},
		{"/org/freedesktop/secrets/collection/default", dbustypes.CollectionRef{}},
		{"/org/freedesktop/secrets/collection/", dbustypes.CollectionRef{}},
		{"/org/freedesktop/secrets", dbustypes.CollectionRef{}},
		{"/completely/different/path", dbustypes.CollectionRef{}},
	}

	for _, tc := range tests {
		assert.Equal(t, tc.want, parsedCollection(t, itemObjects{}, tc.path), "itemObjects.parse(%q)", tc.path)
	}
}

func TestCollectionTreeParse(t *testing.T) {
	tests := []struct {
		path string
		want dbustypes.CollectionRef
	}{
		{"/org/freedesktop/secrets/collection/login", dbustypes.CollectionRef{Name: "login"}},
		{"/org/freedesktop/secrets/aliases/default", dbustypes.CollectionRef{Name: "default", Alias: true}},
		{"/org/freedesktop/secrets/collection/login/item1", dbustypes.CollectionRef{Name: "login"}},
		{"/org/freedesktop/secrets/aliases/default/item1", dbustypes.CollectionRef{}},
		{"/org/freedesktop/secrets/session/s1", dbustypes.CollectionRef{}},
	}

	for _, tc := range tests {
		assert.Equal(t, tc.want, parsedCollection(t, collectionTree{}, tc.path), "collectionTree.parse(%q)", tc.path)
	}
}

func TestSearchRequest(t *testing.T) {
	attributes := map[string]string{"service": "gh", "account": "me", "a": ""}
	got := searchRequest(attributes)
	assert.Equal(t, approval.RequestInfo{Payload: approval.SearchPayload{Attributes: attributes}}, got)
}
