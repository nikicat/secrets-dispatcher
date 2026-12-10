---
status: todo
tags: [notification, proxy, refactor]
---

# A slow call that serves no request is a RequestInfo with no payload

## Goal

`senderCall.shown()` (`internal/proxy/slow_upstream.go`) gives an
`approval.RequestInfo` with a nil payload for a call that serves no request.
`slowUpstreamTitle` and `formatSlowUpstreamBody` each check for nil, and each
doc explains what nil means (the body's doc is four lines). Done when the two
kinds of slow call are two notifier methods, such as
`NotifySlowRequest(RequestInfo)` and `NotifySlowSender(SenderInfo)`, and no
notification code checks for a nil payload.

Found by unsmell run 20261210-125943 (findings b6-2, b6-3).
