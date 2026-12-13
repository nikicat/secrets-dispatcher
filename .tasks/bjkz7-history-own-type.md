---
status: todo
tags: [approval, refactor, inline-generic-machinery]
---

# The manager's History is a type of its own

## Goal

`Manager` in `internal/approval/manager.go` holds History as three fields,
`historyMu`, `history` and `historyMax`, and three methods (`pushHistory`,
`History`, `GetHistoryEntry`) do nothing but guard that capped, newest-first
list. Its cap and order are rules of the list, written inside the manager.

## Next

Move the list, its cap and its lock into a type with push, a newest-first copy
and a lookup by request ID; `Manager` keeps one field of it. `NewManager` and
`NewDisabledManager` both set its cap, so the type's constructor takes it.
