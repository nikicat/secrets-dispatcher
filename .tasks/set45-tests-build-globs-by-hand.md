---
status: todo
tags: [refactor, approval, repeated-derivation]
---
# Tests build Globs by hand

## Goal
`approval.MustGlobs` and `approval.LiteralGlobs` build a rule's globs, but
about 25 test sites still write `Globs{MustGlob(x)}`, `{MustGlob(x)}` or
`Globs{LiteralGlob(a), …}` by hand: `internal/approval/manager_test.go`,
`batch_authz_test.go`, `types_test.go` (around lines 80 and 145-167),
`rule_test.go:76` and `internal/api/websocket_test.go:314,332`.

## Next
Replace each with `MustGlobs(...)` or `LiteralGlobs(...)`; `go test -tags dev ./...`.
