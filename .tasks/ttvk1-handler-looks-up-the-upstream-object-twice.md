---
status: todo
tags: [proxy, refactor, repeated-derivation]
---
# handler looks up the upstream object twice

## Goal
`internal/proxy/handler.go:51`, `internal/proxy/handler.go:58`: handler.callUpstream and handler.getProperty each look up the upstream object with h.backendConn.Object(string(dbus.ServiceName), path).

Found by unsmell run 20261210-210331 (b6-9).

## Next
- a method handler.upstreamObject(path dbus.ObjectPath) dbus.BusObject used by both
