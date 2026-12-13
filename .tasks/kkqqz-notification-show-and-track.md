---
status: todo
tags: [notification, refactor, duplication]
---
# Showing a request's notification and tracking it are written three times

## Goal
In `internal/notification/handler.go`, `sendNotification`, `handleCancelled` and `handleRefused` each call `h.notifier.Notify`, log the error, and then record the notification under the lock with `h.shown.track(req.ID, id)`. A notification that is shown but not tracked loses its actions, so the two belong in one method, such as `h.show(req.ID, msg) bool`, which logs its own failure. Done when every Notify for a request goes through it, and the tests in `handler_test.go` still pass.

## Related
- T8jvh8: folding bursts goes through the same Notify call sites.
