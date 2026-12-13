---
status: todo
tags: [api, refactor, missing-receiver]
---
# api tests pass the manager and the handlers over it side by side

## Goal
`internal/api/gpgsign_test.go:62`, `internal/api/gpgsign_test.go:84-85`, `internal/api/gpgsign_test.go:136-139`: postGPGSignPending(t, mgr, h, body) at gpgsign_test.go:62 takes a manager and the handlers built over it, and passes mgr straight to waitPending. Each test pairs NewManagerForTest(ManagerConfig{}) with testHandlers(t, mgr): gpgsign_test.go:84-85 and :136-137 in the changeset, and about 20 unchanged tests. remoteHarness (remote_test.go:24) already bundles mgr with the handlers, and its waitPending repeats the shape.

Found by unsmell run 20261210-210331 (b3-10).

## Next
- Add a testAPI{mgr, h} fixture built by newTestAPI(t, cfg). postGPGSign, postGPGSignAsync, postGPGSignPending, waitPending and serve become its methods, and remoteHarness embeds it.
