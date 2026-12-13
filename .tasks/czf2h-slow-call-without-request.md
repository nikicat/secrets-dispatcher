---
status: todo
tags: [notification, proxy, refactor, algebraic-blindness]
---

# A slow call that serves no request is a Request with no payload

## Goal

`senderCall.shown()` (`internal/proxy/slow_upstream.go`) gives an
`approval.Request` with a nil payload for a call that serves no request, and
`slowUpstreamTitle` checks for nil and its doc explains what nil means. Done
when the two kinds of slow call are two notifier methods, such as
`NotifySlowRequest(*Request)` and `NotifySlowSender(SenderInfo)`, and no
notification code checks for a nil payload.

Found by unsmell run 20261210-125943 (findings b6-2, b6-3); the body's nil
check went in run 20261211-025306 (finding b8-2).
