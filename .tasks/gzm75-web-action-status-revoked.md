---
status: todo
tags: [web, refactor, split-protocol]
---
# The web UI's ActionResponse status is a hand copy of Go's

## Goal
`web/src/lib/types.ts` (ActionResponse) lists `status` by hand, a copy of the Go constants `api.Action*` (`internal/api/types.go`). The zod-boundary branch added the missing `"revoked"`, but nothing fails when the two diverge again. Done when a test does.

## Next
Derive the enum from one list that `wire-golden.ts` checks against Go. Found by unsmell run 20261215-121042 (b2-17).
