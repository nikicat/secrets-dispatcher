---
status: todo
tags: [refactor, approval, primitive-obsession]
---
# A requester's subject is a bare string

## Goal

`RequesterVariant.Subject` and `Requester.Subject` (internal/approval/requester.go)
return a bare `string`: the plain text that names who asks, which a frontend
escapes (ADR 0021). Its consumers (notification/body.go, request.go) cannot tell
it from any other text. Found by unsmell run 20261215-150534 (b3-4).

## Next

Give it its own type, `approval.Subject`, returned by both methods; the two
variants that return their name convert `RequesterName` once. Check against
Tf02ak, which reshapes a request into subject, action, target and description.
