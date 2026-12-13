---
status: todo
tags: [notification, refactor, duplication]
---
# The timed-out follow-up names who asks as the body does

## Goal
`followUpMessage` (`internal/notification/handler.go`) titles the follow-up
"<invoker> timed out", with `InvokerName()` or else "client". That is a
third way to say who asks, beside `Requester.Subject` (the body and the audit
log) and `Requester.Name`. Found by unsmell run 20261210-143329 (b1-13).

## Next
Title it with `Requester.Subject`, as the body does: "<subject> timed out".
