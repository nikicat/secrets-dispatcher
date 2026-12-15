---
status: todo
tags: [api, tests]
---
# The session WebSocket tests fail now and then under -race

## Goal

`TestEndingASessionClosesItsWebSockets` and `TestExpiredSessionClosesItsWebSockets`
(internal/api/sessions_test.go:70, :98) fail intermittently under `go test -race`:
the read sees close code -1 instead of 1000. Seen 4 of 6 runs at fdf4961 and
2 of 3 later, so it predates the push work. Found by unsmell run
20261215-150534 (r1-11).

## Next

Find whether the server closes the connection before writing the close frame,
or the test reads before the frame arrives; fix the cause, not the timeout.
