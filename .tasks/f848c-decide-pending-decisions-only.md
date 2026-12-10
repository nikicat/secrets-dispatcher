---
status: todo
tags: [approval, refactor]
---
# Decide takes only decisions that end a pending request

## Goal
`Manager.Decide` in `internal/approval/manager.go:344` takes any `Decision`.
So `DecisionTrustedSigner`, or a `MadeRule.Decision()`, whose deciders settle a
request at once (`EndsPending` is false), can end a pending request. History
then records it as settled at once, which it was not.

## Next
Options:
- a narrower type, say `PendingDecision`, which only `Approval`, `Denial` and
  `Cancellation` return, and which `Decide` takes. It crosses into
  `internal/api` (resolver.go) and `internal/notification` (handler.go).
- `Decide` errors when `!d.EndsPending()`.

The type makes the mistake impossible. The check is smaller.
