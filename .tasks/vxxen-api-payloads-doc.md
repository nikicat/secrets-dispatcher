---
status: todo
tags: [httpproxy, refactor, long-comment]
---
# API.payloads' doc says what its callee does with l

## Goal
`API.payloads` in `internal/httpproxy/proxy.go` has a four-line doc with "The
operations' templates send their lookup calls to l.", which describes a
callee's use of the parameter.

## Next
Delete that sentence; the result and the error contract stay.

Found by unsmell run 20261213-032907 (b4-11).
