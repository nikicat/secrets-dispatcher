---
status: todo
tags: [refactor, api, duplicated-knowledge]
---
# The gate and the caller both say how a request is identified

## Goal
`internal/api/sessions.go` states "a browser by its session's cookie, or the
CLI by the master token" twice: on `gate` (lines 16-17) and on `caller`
(lines 48-49). The second copy goes stale at the next change to either.

## Next
The `caller` doc keeps the fact; the `gate` doc says only what the gate does
and points to `caller`.
