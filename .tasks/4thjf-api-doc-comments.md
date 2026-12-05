---
status: todo
tags: [docs, api]
---
# api doc comments open with their names or use parameters as nouns

## Goal
- `mockClientProvider`'s doc (`internal/api/websocket_test.go`) opens with its
  name.
- `internal/api/handlers_test.go` helper docs use parameter names as nouns
  ("on auth", "for items", "once mgr lists it as pending", "after timeout").
- The JSON response writer's and the body decoder's docs in
  `internal/api/handlers.go` use parameter names as nouns, and leave the
  decoder's failure responses unstated.

Done when each tautology is deleted or keeps only its fact in a verb-first
opening, and the helpers say "the given …". Tvycht's sweep fixed the api docs
that opened with their names.

Found by the 2026-11-22 20:25 unsmell run (`.git/unsmell/20261122-202523`) (b3-9, b4-7, b4-8).
