---
status: todo
tags: [test, proxy]
---
# TestProxyReleasesBusNameBeforeClosingBackend races under -race

## Goal
`go test -race -count=20 -run TestProxyReleasesBusNameBeforeClosingBackend
./internal/proxy/` reports a DATA RACE in about 6 of 20 runs, on master too.
The test's extra `ExportSubtree` on the mock's connection
(internal/proxy/busname_test.go:64-68) races godbus's `LookupObject` for a call
that the connection already serves. `Register` (internal/testutil/mockservice.go)
requests the bus name before that export, so a call can arrive first. The doc
on `newMockServiceEnvWith` (internal/proxy/testbus_test.go:57-80) claims the
order avoids the race, which is false.

Done when `-race -count=50` passes and the false doc is gone.

## Next
`Register` takes the extra exports (or a hook) and runs them before
`RequestName`, so every export comes before the first call.

Found by the 2026-11-26 unsmell run, re-check 3 (r3-8).
