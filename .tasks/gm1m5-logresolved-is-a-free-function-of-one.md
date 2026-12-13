---
status: todo
tags: [approval, refactor, missing-receiver]
---
# logResolved is a free function of one HistoryEntry

## Goal
`internal/approval/manager.go:276-279`: logResolved (manager.go:277) is a free function whose only input is a HistoryEntry, and it only logs it. That is the placement tell of a method on HistoryEntry. The lines are unchanged.

Found by unsmell run 20261210-210331 (b1-8).

## Next
- a HistoryEntry.logResolved (or log) method beside HistoryEntry.logAttrs in request.go, called by finish and settleUnrecorded
