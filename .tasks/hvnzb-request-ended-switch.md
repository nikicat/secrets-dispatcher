---
status: todo
tags: [notification, approval, refactor, if-forest]
---
# The notification handler switches on how a request ended

## Goal
`Handler.RequestEnded` (`internal/notification/handler.go`) switches on
`entry.Decision.Resolution()` to pick refused, cancelled or resolved handling.
That is a kind switch. Found by unsmell run 20261210-143329 (b1-15).

## Next
Options: the Observer gets one method per way a request ends
(RequestRefused, RequestCancelled, RequestResolved), or the resolution
dispatches to a visitor. Both span approval and notification; decide with
Tnfycw, which gives the observers a type of their own.
