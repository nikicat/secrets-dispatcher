---
status: todo
tags: [service, refactor, missing-receiver]
---
# apiServer is threaded through four functions in main.go

## Goal
`main.go:680-750`: apiServer is a parameter of serveAPISocket (main.go:680), shutdownAPI (main.go:694), dispatcher.serveRemotes (main.go:714) and dispatcher.serveRemoteProxies (main.go:729): one process-lifetime value threaded through four functions.

Found by unsmell run 20261210-210331 (b8-9).

## Next
- a serving type (dispatcher plus apiServer, built after NewServer) whose methods are those four
