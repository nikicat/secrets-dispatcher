---
status: todo
tags: [refactor, approval]
---
# Two matchers spell the same exe-in-chain test

## Goal
`TrustedSigner.matches` and `ProcessMatcher.matches` (`internal/approval/types.go`)
each write "some process in the chain has an exe path that satisfies X" with
`slices.ContainsFunc` and `p.ExePath()`.

Done when one named helper over the process chain (an exe-matching predicate)
serves both matchers.

Part of Tv45jy. Found by the 2026-11-22 20:25 unsmell run (`.git/unsmell/20261122-202523`) (b5-12).
