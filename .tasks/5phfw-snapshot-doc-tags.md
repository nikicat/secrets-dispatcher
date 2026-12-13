---
status: todo
tags: [api, refactor, restated-code]
---
# The snapshotMsg doc does not read back its tags

## Goal
The doc of `snapshotMsg` in `internal/api/websocket.go:62-63` says "The lists
have no omitempty, so they are always present in the JSON." That reads the
struct tags back. It goes stale when a tag changes.

## Next
Cut the doc to `// The state a WebSocket peer starts from.`
