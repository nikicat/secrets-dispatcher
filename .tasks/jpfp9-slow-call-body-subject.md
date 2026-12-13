---
status: todo
tags: [notification, refactor, duplication]
---
# The slow-call notification names who asks by the raw process chain

## Goal
`formatSlowUpstreamBody` (`internal/notification/slow_upstream.go`) writes the
sender's process chain, while the approval body writes `Requester.Subject`.
A local caller with no chain then shows nothing, and a remote caller shows a
chain instead of its client (ADR 0003). Found by unsmell run 20261210-143329
(r1-3).

## Next
Write `Requester.Subject` there too. It changes the text users see.
