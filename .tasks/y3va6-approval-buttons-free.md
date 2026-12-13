---
status: todo
tags: [notification, refactor, misplaced-rule]
---
# approvalButtons never uses its Handler

## Goal
`Handler.approvalButtons` (`internal/notification/handler.go`) reads only the
request, never the handler. Found by unsmell run 20261210-143329 (b1-14).

## Next
Make it a free function `approvalButtons(req *approval.Request) []Button`.
