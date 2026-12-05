---
status: todo
tags: [refactor, proxy, systemd]
---
# The systemd D-Bus protocol lives in package proxy

## Goal
The systemd D-Bus protocol (bus name, object path, GetUnitByPID, the
unit-path prefix and its escape decoding) lives in package proxy, split
between `senderinfo.go` and `unitpath.go`, while `internal/systemd` owns
`systemd.Unit`. The hex decoding is hand-rolled, and DecodeUnitPath takes a
string where its caller holds a `dbus.ObjectPath`.

Done when `internal/systemd` has `UnitFromObjectPath(dbus.ObjectPath) (Unit,
bool)`, decoding with encoding/hex, and the systemd1 names as constants;
proxy's unitByPID calls it, and `unitpath.go` goes.

Part of Tv45jy. Found by the 2026-11-22 20:25 unsmell run (`.git/unsmell/20261122-202523`) (b12-13).
