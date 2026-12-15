---
status: todo
tags: [web, refactor, duplication]
---
# The WebSocket reconnect repeats getStatus's logged-out rule

## Goal
`verifyAuthAndReconnect` in `web/src/lib/websocket.ts` fetches `/api/v1/status` by hand and reads a 401 as logged out, the rule `getStatus` in `api.ts` already owns; its comments narrate the branches. Done when it calls `getStatus`: null stops and reports the auth error, a status or a throw schedules a reconnect.

Found by unsmell run 20261215-225314 (finding b2-8).
