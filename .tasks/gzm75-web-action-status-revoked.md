---
status: todo
tags: [web, refactor, split-protocol]
---
# The web UI's ActionResponse status lacks "revoked"

## Goal
`web/src/lib/types.ts` (ActionResponse, ~:290) types `status` as a union that lacks `"revoked"`, which the Go API sends as `api.ActionRevoked` (`internal/api/types.go`). Done when the union matches the Go constants and a test fails when they diverge.

## Next
Add `"revoked"`, then derive the union from one list that `wire-golden.ts` checks against Go. Found by unsmell run 20261215-121042 (b2-17).
