---
status: todo
tags: [refactor, proxy]
---
# The proxy manager builds a socket client's info in three places

## Goal
`proxy.SocketClient(name, path)` is built in `Manager.Clients`, `startProxy`
and `serve` (`internal/proxy/manager.go`), and `serve` takes the socket path
beside the instance because proxyInstance does not know its own socket.

Done when proxyInstance holds its ClientInfo, built once in startProxy, and
Clients, serve and the notify calls read it; serve drops its socketPath
parameter.

Part of Tv45jy. Found by the 2026-11-22 20:25 unsmell run (`.git/unsmell/20261122-202523`) (b12-5).
