---
status: todo
tags: [notification, refactor, restated-code]
---
# Notification tests narrate the next line

## Goal
`internal/notification/handler_test.go:91`, `internal/notification/handler_test.go:248`, `internal/notification/handler_test.go:253`, `internal/notification/handler_test.go:288`: mockApprover.fail's doc "Returns the configured error." reads the getter back, and the comments "Create notification", "Approve should close it" and "Should not panic or call close" narrate the next line.

Found by unsmell run 20261210-210331 (b7-6).

## Next
- delete the four comments
