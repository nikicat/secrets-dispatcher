---
status: todo
tags: [notification, refactor, duplication]
---
# Notification tests rebuild the rule duration

## Goal
`internal/notification/handler_test.go:538`, `internal/notification/handler_test.go:550`: Both tests rebuild approval.MustParseRuleDuration(2 * time.Minute), which is the value of ruleDuration (handler.go:27) and of approval.RuleDurationForTest (internal/approval/fixtures.go:79).

Found by unsmell run 20261210-210331 (b7-2).

## Next
- compare against ruleDuration, the value the handler passes
