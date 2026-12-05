---
status: todo
tags: [refactor, approval]
---
# Split approval/manager.go by concept

## Goal
`internal/approval/manager.go` is about 1000 lines and holds several concepts:
the request model (RequestInfo, Payload, Request, Pending), Resolution and
HistoryEntry, the auto-approve rule type and its matching, the Manager's
pending and History core, the approval cache and client claims, and the
trust-rule and trusted-signer checks.

Done when it is split by concept: `request.go` takes the request model,
`autoapprove.go` the AutoApproveRule type and the Manager's auto-approve
methods, `cache.go` the approval cache and Claim/ReleaseClient, and
`manager.go` keeps the Manager core and its History. A move only, no code
changes.

Part of Tv45jy. Found by the 2026-11-22 20:25 unsmell run (`.git/unsmell/20261122-202523`) (b6-11).
