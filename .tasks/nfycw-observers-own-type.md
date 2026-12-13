---
status: todo
tags: [approval, refactor, inline-generic-machinery]
---

# The manager's observers are a type of their own

## Goal

`Manager` in `internal/approval/manager.go` holds its observers as two fields,
`observersMu` and `observers`, and three methods (`Subscribe`, `Unsubscribe`,
`notify`) do nothing but guard that set. It is a generic fan-out with no
approval logic in it, written inside the manager.

## Next

Move the set and its lock into a type, such as `observers`, with `Subscribe`,
`Unsubscribe` and a delivery method; `Manager` embeds it or keeps one field of
it. Check the repo's own utilities first for an existing fan-out to reuse. The
order that `Manager.finish` keeps (History, then the waiter, then the
observers) stays in the manager.
