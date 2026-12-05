---
status: todo
tags: [refactor, gpgsign]
---
# The thin client reads its remote socket env var deep in sign

## Goal
`SECRETS_DISPATCHER_REMOTE_SOCKET` is read in `thinClient.sign`
(`internal/gpgsign/run.go`), two calls below Run, while
`SECRETS_DISPATCHER_DEBUG` is read at the edge in Run.

Done when Run reads both into thinClient (debug, and the remote socket as a
`unixsock.Path`) and sign branches on the field.

Part of Tv45jy. Found by the 2026-11-22 20:25 unsmell run (`.git/unsmell/20261122-202523`) (b2-10).
