---
status: todo
tags: [refactor, daemon]
---
# daemon.Run mixes its steps with detail, and its bus name is spelled twice

## Goal
- `BusName` and `Interface` (`internal/daemon/dispatcher.go`) spell the same
  literal "net.mowaka.SecretsDispatcher1".
- `daemon.Run` (`internal/daemon/daemon.go`) interleaves its steps with the
  introspection literal and the bus choice, with comments that restate each
  call and one that names its caller.

Done when Interface is declared from BusName, an `exportDispatcher(conn, d)`
helper holds the introspection, and the restating comments go.

Part of Tv45jy. Found by the 2026-11-22 20:25 unsmell run (`.git/unsmell/20261122-202523`) (b14-19, b14-20).
