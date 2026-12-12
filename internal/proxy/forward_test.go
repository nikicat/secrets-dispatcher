package proxy

import (
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/nikicat/secrets-dispatcher/internal/dbus"
	"github.com/nikicat/secrets-dispatcher/internal/sender"
)

func TestHeaderAccessors(t *testing.T) {
	msg := dbus.Message{Headers: map[dbus.HeaderField]dbus.Variant{
		dbus.FieldSender:    dbus.MakeVariant(":1.42"),
		dbus.FieldPath:      dbus.MakeVariant(dbus.ObjectPath(dbus.ServicePath)),
		dbus.FieldInterface: dbus.MakeVariant(string(dbus.ServiceInterface)),
		dbus.FieldMember:    dbus.MakeVariant("OpenSession"),
	}}
	assert.Equal(t, sender.UniqueName(":1.42"), senderOf(msg))
	assert.Equal(t, dbus.ObjectPath(dbus.ServicePath), dbus.PathOf(msg))
	assert.Equal(t, dbus.ServiceInterface, interfaceOf(msg))
	assert.Equal(t, "OpenSession", memberOf(msg))

	var bare dbus.Message
	assert.Empty(t, senderOf(bare))
	assert.Empty(t, dbus.PathOf(bare))
	assert.Empty(t, interfaceOf(bare))
	assert.Empty(t, memberOf(bare))
}
