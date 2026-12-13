---
status: todo
tags: [web, refactor, unparsed-input]
---
# The web client checks each WebSocket message when it arrives

## Goal
`handleMessage` in `web/src/lib/websocket.ts` casts the output of
`JSON.parse` to `WSMessage` with no check. A wire change fails only where a
field is read, far from the cause. The last one dropped
`auto_approve_duration_seconds` and added `by`, and nothing caught it at the
edge.

## Next
Validate the message where it arrives, against a schema. Options: a schema
library such as zod (a new dependency), or hand-written guards per message
type. Pick one.
