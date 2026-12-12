package approval

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/nikicat/secrets-dispatcher/internal/dbus"
)

func TestSecretObjectWithProperties(t *testing.T) {
	login := dbus.CollectionName("login")
	obj := SecretObject{Path: "/org/freedesktop/secrets/collection/login", Collection: &login}
	got, err := obj.WithProperties(map[string]dbus.Variant{
		dbus.ItemLabel:      dbus.MakeVariant("token"),
		dbus.ItemAttributes: dbus.MakeVariant(map[string]string{"service": "gh"}),
		"Label":             dbus.MakeVariant("unqualified"),
	})
	require.NoError(t, err)
	assert.Equal(t, SecretObject{
		Path:       "/org/freedesktop/secrets/collection/login",
		Label:      "token",
		Attributes: map[string]string{"service": "gh"},
		Collection: &login,
	}, got)

	_, err = SecretObject{Path: "/c"}.WithProperties(map[string]dbus.Variant{
		dbus.ItemLabel: dbus.MakeVariant(42),
	})
	assert.Error(t, err, "a mistyped label")
}
