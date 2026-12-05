---
status: todo
tags: [refactor, web]
---
# The web socket hand-rolls its reconnect backoff

## Goal
`ApprovalWebSocket` (`web/src/lib/websocket.ts`) hand-rolls exponential backoff
(reconnectDelay, its max, the reset, the doubling) beside its connection logic,
with narrating comments.

Done when a small Backoff (next, reset) in `web/src/lib`, with its own test,
serves it, as `poll.Backoff` does on the Go side.

Part of Tv45jy. Found by the 2026-11-22 20:25 unsmell run (`.git/unsmell/20261122-202523`) (b15-13).
