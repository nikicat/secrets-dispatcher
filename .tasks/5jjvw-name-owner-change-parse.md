---
status: todo
tags: [refactor, proxy, notification]
---
# NameOwnerChanged is parsed by position in two places

## Goal
`clientTracker.processSignals` (`internal/proxy/tracker.go`) reads the
NameOwnerChanged body by position with three type assertions and writes "a
unique name lost its owner" inline. The notifier's processSignals
(`internal/notification/dbus_notifier.go`) parses its signals by position too.

Done when a `nameOwnerChange{name, oldOwner, newOwner}` is parsed from the
signal in one function, with a `disconnected() (sender.UniqueName, bool)`
method, and the ':' test is a `sender.UniqueName` method.

Part of Tv45jy. Found by the 2026-11-22 20:25 unsmell run (`.git/unsmell/20261122-202523`) (b12-20).
