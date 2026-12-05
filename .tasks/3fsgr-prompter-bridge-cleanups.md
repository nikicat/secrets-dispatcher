---
status: todo
tags: [refactor, proxy]
---
# The prompter bridge duplicates its unexport and carries a dead logger

## Goal
- `prompterBridge.close` repeats `unexportCallback`'s body in its loop
  (`internal/proxy/prompter.go`).
- `prompterCallback.logger` is set and never read.
- Both bridge tests (`internal/proxy/prompter_test.go`) build a
  mockShellPrompter with the same channels, export it and claim the prompter
  name.

Done when one unexport-under-lock serves both, the field is gone, and a
`startShellPrompter(t, frontAddr)` helper serves both tests.

Part of Tv45jy. Found by the 2026-11-22 20:25 unsmell run (`.git/unsmell/20261122-202523`) (b10-14, b10-15, b10-17).
