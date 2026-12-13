---
status: todo
tags: [web, refactor, unparsed-input]
---
# Timestamps are parsed again at every use

## Goal
`Timestamp` is a plain string alias (`web/src/lib/types.ts:47`), so each use parses it again: `Date.parse` in the pending sort (`web/src/App.svelte:376`) and `new Date(...)` at :280, :304, :342 and :400. Done when timestamps are parsed once, where the snapshot and events arrive in `web/src/lib/websocket.ts`, and the fields are typed as `Date` (or epoch ms), so the sort is `b.created_at.getTime() - a.created_at.getTime()` and the formatters take a `Date`.

## Next
Change the parse in websocket.ts, the field types in types.ts, then every reader. Tfs59g (time module) moves the formatters but does not change the parsing; doing this one first makes its formatters simpler. Found by unsmell run 20261209-140551 (s-4).

## Related
- Tfs59g waits on this one.
