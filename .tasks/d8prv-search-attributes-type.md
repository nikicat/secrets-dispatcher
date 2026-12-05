---
status: todo
tags: [refactor, proxy]
---
# Search attribute dicts are map[string]string

## Goal
The SearchItems handlers (`internal/proxy/service.go`, `collection.go`) and the
mock's SearchItems and AddItem take the attribute dict as `map[string]string`,
beside `dbustypes.Attributes`.

Done when they take `dbustypes.Attributes` (converted at the godbus method's
first line if godbus will not decode into the named type). The audit log then
prints attributes through `Attributes.String`, which changes its format.

Part of Tv45jy. Found by the review of the 2026-11-22 20:25 unsmell run (`.git/unsmell/20261122-202523`)'s fixes (r2-4).
