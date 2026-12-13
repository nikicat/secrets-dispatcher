---
status: todo
tags: [notification, refactor, unnamed-tuple]
---
# Notification tests return an unnamed handler triple

## Goal
`internal/notification/handler_test.go:130-173`, `internal/notification/handler_test.go:192-198`: newTestHandler and newTestHandlerWithDelay return the unnamed triple (*Handler, *mockNotifier, *mockApprover), discarded with _ at most of 17 call sites, and runAction, notificationOf, requestOf and refuse each take the handler under test as their first argument.

Found by unsmell run 20261210-210331 (b7-3).

## Next
- A testHandler struct {*Handler; notifier *mockNotifier; approver *mockApprover} returned by newTestHandler(delay), with runAction, notificationOf, requestOf and refuse as its methods.
