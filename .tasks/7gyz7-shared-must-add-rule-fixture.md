---
status: todo
tags: [refactor, tests]
---
# mustAddRule is written twice

## Goal
The `mustAddRule` helper has the same body (make the rule from the request,
fail on error, add it) in `internal/approval/autoapprove_test.go` and
`internal/api/handlers_test.go`.

Done when one exported fixture in `internal/approval/fixtures.go` serves both
packages.

Part of Tv45jy. Found by the 2026-11-22 20:25 unsmell run (`.git/unsmell/20261122-202523`) (b6-13, x-16).
