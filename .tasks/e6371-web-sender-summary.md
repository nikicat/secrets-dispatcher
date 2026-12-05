---
status: todo
tags: [refactor, web]
---
# HistoryEntry copies RequestCard's sender formatting

## Goal
`formatSenderInfo` in `web/src/lib/HistoryEntry.svelte` is RequestCard's plus
a repo prefix, with the same narrating comments and a dead guard on a
required field.

Done when one `senderSummary(request)` in a lib module serves both, and
HistoryEntry adds its prefix around it.

Part of Tv45jy. Found by the 2026-11-22 20:25 unsmell run (`.git/unsmell/20261122-202523`) (b15-10).
