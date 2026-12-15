---
status: todo
tags: [web, history]
---
# The web history survives a reconnect or a reload

## Goal
The web UI loses history it has already shown. On each (re)connect the
WebSocket snapshot replaces `history` wholesale (`App.svelte`, `onSnapshot`),
and the snapshot holds only what the manager keeps in memory: at most
`HistoryMax` entries (default 100, `internal/approval/manager.go`), all gone
when the daemon restarts. Rule-approved reads such as `github.graphql.query`
arrive several a minute, so a reload or reconnect after a while shows only the
last few minutes, and a request the user decided earlier drops out.

Done when a reload, a reconnect and a daemon restart keep the entries the page
had, newest first, without duplicates.

## Next
Decide where the history lives:
- the daemon persists it in its state directory and the snapshot serves it
  (one history for every browser and the CLI's `history`), or
- the page keeps what it has seen (IndexedDB) and merges each snapshot into it
  by request id (per browser; nothing for the CLI).

Either way, bound it by age or count, and see T34h23: if the default view
hides rule-answered entries, they need not push decided ones out.
