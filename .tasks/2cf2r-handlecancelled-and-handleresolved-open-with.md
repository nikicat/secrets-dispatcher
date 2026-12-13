---
status: todo
tags: [notification, refactor, duplication]
---
# handleCancelled and handleResolved open with the same retract

## Goal
`internal/notification/handler.go:329-334`, `internal/notification/handler.go:355-358`: handleCancelled and handleResolved both open with "if h.pending.Cancel(id) return; h.closeFor(id)", the rule that a request ending takes its notification away whether or not it was shown yet.

Found by unsmell run 20261210-210331 (b7-8).

## Next
- one method, h.retract(id) (wasShown bool), that cancels the pending notification or closes the shown one; handleResolved becomes it, and handleCancelled returns early unless it reports a shown notification.
