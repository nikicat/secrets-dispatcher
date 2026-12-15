---
status: todo
tags: [web, refactor, if-forest]
---
# The WebSocket client dispatches by a switch and a hand-written callbacks interface

## Goal
`web/src/lib/websocket.ts` `handleMessage` switches on `msg.type` to unpack each variant into its own callback, and `ApprovalWebSocketCallbacks` mirrors the WSMessage union by hand. `sw.ts` already dispatches pushes through a per-variant table (`onPush`). Done when the callbacks are typed from the union and dispatched by the message's type.

Found by unsmell run 20261215-225314 (finding b2-7).

## Next
Type the callbacks as `{ [T in WSMessage["type"]]?: (m: Extract<WSMessage, { type: T }>) => void }` and call `callbacks[msg.type]?.(msg)`; the snapshot's version check stays in front. App.svelte's handlers take the message.
