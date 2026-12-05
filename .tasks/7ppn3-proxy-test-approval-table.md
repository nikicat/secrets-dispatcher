---
status: todo
tags: [tests]
---
# Root proxy tests hand-write the approval table's shape four times

## Goal
`TestProxyItemDelete…`, `…CollectionDelete…`, `…SetSecret…` and
`…CreateItemRequiresApproval` (`proxy_test.go`) hand-write the shape that the
table-driven `TestProxyApprovalRequestCalls` runs for the same calls, and
`approval.ManagerConfig{Timeout: 30s, HistoryMax: 100}` is written nine
times. Helper docs use parameter names as nouns ("Connects p to…", "through
mgr").

Done when the approve path is folded into the table and the four tests go, one
`newApprovalManager(t, opts)` builds the config, and the helper docs say "the
given …".

Part of Tv45jy. Found by the 2026-11-22 20:25 unsmell run (`.git/unsmell/20261122-202523`) (b13-12, b13-13).
