---
status: todo
tags: [web, refactor, restated-code]
---
# The WebSocket client's close codes are bare numbers

## Goal
`web/src/lib/websocket.ts` (~:81-101) tests close codes 1008 and 1006 as bare numbers, each explained by a comment, and the onerror handler holds only a comment. Done when the codes are named constants and the narrating comments are gone.

Found by unsmell run 20261215-225314 (finding b2-10).
