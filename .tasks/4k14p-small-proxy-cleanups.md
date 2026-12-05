---
status: todo
tags: [refactor, docs, proxy]
---
# Small proxy cleanups: dead context check, parameter-noun docs, restating comments

## Goal
- `Proxy.Run`'s nil check on `frontConn.Context()` is dead: godbus's
  `Conn.Context` always returns a set context (`internal/proxy/proxy.go`).
- The NewFactory, Claim and Claim.Dial docs use parameter names as nouns
  ("serve upstream", "with chains", "Claims client", "the bus that front
  opens").
- CreateItem's cache comment (`internal/proxy/collection.go`) restates the next
  line and names an outside caller ("e.g., gh verification"); keep only the
  reason: a client that reads back the item it just created is not asked
  again.
- `Manager.Unsubscribe` (`internal/proxy/manager.go`) hand-rolls an
  index-and-splice loop; use `slices.DeleteFunc`.
- Body comments in the proxy manager, senderinfo and tracker say what the next
  line does ("Create the sockets directory…", "Get PID", "Decode the unit
  path…", "Start goroutine…", "Cancel all pending contexts"); keep only the
  ones with a local reason.

Done when each is fixed as above.

Part of Tv45jy. Found by the 2026-11-22 20:25 unsmell run (`.git/unsmell/20261122-202523`) (b10-18, b10-20, b11-17, b12-6, b12-7).
