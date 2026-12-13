---
status: todo
tags: [refactor, cli, mixed-altitude]
---
# serveCmd.Run interleaves setup detail between its steps

## Goal
`main.go:484-580`: ~95 lines order named steps (logger, keyring relay,
dispatcher, auth, downstreams, API server, remotes, proxies) and interleave
detail: the AfterFunc log closure, the `api.ServerConfig` literal, the APIOnly
branch twice, slog lines. Found by unsmell run 20261213-233437 (b3-8).

## Next
Extract the API server's construction and start (509-561) and the APIOnly wait
into named dispatcher methods, so Run reads as its steps. Related: 5gzrr (the
apiServer those methods would share).
