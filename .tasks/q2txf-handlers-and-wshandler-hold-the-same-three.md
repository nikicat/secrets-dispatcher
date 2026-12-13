---
status: todo
tags: [api, refactor, data-clump]
---
# Handlers and WSHandler hold the same three values

## Goal
`internal/api/server.go:47-48`, `internal/api/websocket.go:121-140`, `internal/api/handlers.go:22-38`: Handlers and WSHandler both hold manager, clientProvider and auth from one ServerConfig. NewHandlers takes cfg whole, while NewWSHandler takes four of its fields (server.go:48, changed only by the field rename).

Found by unsmell run 20261210-210331 (b4-9).

## Next
- One API type holds manager, provider and auth, and both handler sets hang off it; or NewWSHandler takes ServerConfig as NewHandlers does.
