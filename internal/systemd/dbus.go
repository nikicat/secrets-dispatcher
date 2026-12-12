package systemd

import (
	"encoding/hex"
	"strings"

	"github.com/godbus/dbus/v5"

	dbustypes "github.com/nikicat/secrets-dispatcher/internal/dbus"
)

// The systemd manager on D-Bus.
const (
	BusName             dbustypes.Name   = "org.freedesktop.systemd1"
	ManagerPath         dbus.ObjectPath  = "/org/freedesktop/systemd1"
	ManagerGetUnitByPID dbustypes.Member = "org.freedesktop.systemd1.Manager.GetUnitByPID"
	unitPathPrefix                       = "/org/freedesktop/systemd1/unit/"
)

// The length of one escaped byte in a path element, such as "_2e".
const escapedByteLen = 3

// Returns the unit that the given unit object path names, such as ssh.service
// for .../unit/ssh_2eservice. Reports false when the path is not a unit path.
func UnitFromObjectPath(path dbus.ObjectPath) (Unit, bool) {
	encoded, ok := strings.CutPrefix(string(path), unitPathPrefix)
	if !ok || encoded == "" {
		return "", false
	}
	return Unit(unescapePathElement(encoded)), true
}

// Decodes the _XX hex escapes of a D-Bus path element. An underscore that
// starts no valid escape stays as it is.
func unescapePathElement(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		if s[i] == '_' && i+escapedByteLen <= len(s) {
			if decoded, err := hex.DecodeString(s[i+1 : i+escapedByteLen]); err == nil {
				b.Write(decoded)
				i += escapedByteLen - 1
				continue
			}
		}
		b.WriteByte(s[i])
	}
	return b.String()
}
