---
status: todo
tags: [api, refactor, temporal-coupling]
---
# The API server learns its runtime directory only from ServeAPISocket

## Goal
`api.Server.runtimeDir` (internal/api/server.go) is empty until
`ServeAPISocket` runs. `ServeRemote` and `ServeRemoteProxy` work only after it
and otherwise error ("the API server has no API socket"). That is temporal
coupling: a remote socket without the API socket can be written, and fails at
run time.

Done means a remote socket cannot be opened without the runtime directory,
in the types.

## Decisions
- Options: give the server its runtime directory when it is built (e.g. a
  `ServerConfig.RuntimeDir`, absent in API-only mode), or have
  `ServeAPISocket` return a handle whose methods open the remote sockets.

## State
Found by /unsmell run 20261206-225502 (finding b4-13). The coupling predates
the HTTP proxy work; serveRemoteSocket now checks the directory before it
builds a path.

## Next
Pick an option and remove the "no API socket" error path.
