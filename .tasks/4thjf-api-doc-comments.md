---
status: todo
tags: [docs, api]
---
# api doc comments open with their names or use parameters as nouns

## Goal
- `internal/api/websocket.go` and nearby: docs open with their declaration's
  name (WSHandler, wsConnection, Broadcast*, the response types, Resolver,
  NewResolver, Deny, mockClientProvider). "// Active connections" restates
  `conns`. `isConnClosedErr` says "whether err is". Resolver's doc names an
  in-repo reader (notification.Approver).
- `internal/api/handlers_test.go` helper docs use parameter names as nouns
  ("on auth", "for items", "once mgr lists it as pending", "after timeout").
- The JSON response writer's and the body decoder's docs in
  `internal/api/handlers.go` use parameter names as nouns, and leave the
  decoder's failure responses unstated.

Done when each tautology is deleted or keeps only its fact in a verb-first
opening, and the helpers say "the given …". Overlaps Tvycht's sweep; do
whichever lands first and drop the other's api part.

Part of Tv45jy. Found by the 2026-11-22 20:25 unsmell run (`.git/unsmell/20261122-202523`) (b3-9, b4-7, b4-8).
