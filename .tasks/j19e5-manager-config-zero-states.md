---
status: todo
tags: [refactor, approval, config, web]
---
# The auto-approve duration has two owners, and ManagerConfig docs explain zero values

## Goal
- The two-minute auto-approve default (`approval.DefaultAutoApproveDuration`)
  is applied in `approval.NewManager` and again in
  `config.ServeConfig.withDefaults`. The web writes it a third time as 120
  seconds (`App.svelte`, `websocket.ts`), though the snapshot carries the
  server's value.
- `ManagerConfig.ApprovalWindow` ("Zero turns this off.") and
  `AutoApproveDuration` ("Zero means DefaultAutoApproveDuration.") explain
  zero states in their docs.

Done when the duration has one Go owner and ManagerConfig always holds the
real value, so the zero clauses go. ApprovalWindow becomes an optional
window that the config parser sets only when caching is on. The web takes the
duration only from the snapshot and has no default of its own.

Part of Tv45jy. Found by the 2026-11-22 20:25 unsmell run (`.git/unsmell/20261122-202523`) (b6-12, b14-14, x-12).
