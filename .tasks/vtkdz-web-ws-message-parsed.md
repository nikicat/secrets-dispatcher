---
status: todo
tags: [web, refactor, unparsed-input]
---
# The web client parses each WebSocket message when it arrives

## Goal
`handleMessage` in `web/src/lib/websocket.ts` casts the output of
`JSON.parse` to `WSMessage` with no check. A wire change fails only where a
field is read, far from the cause. The last one dropped
`auto_approve_duration_seconds` and added `by`, and nothing caught it at the
edge. Part of T5mx5r.

## Next
Write the WebSocket messages' schemas in zod, and make their types
`z.infer` of them (ADR 0029). Parse in `handleMessage`, drop and log what
fails, and move the snapshot's `?? []` defaults into its schema.
