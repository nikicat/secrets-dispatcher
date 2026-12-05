---
status: todo
tags: [refactor, cli]
---
# cli.Formatter branches on asJSON in every method

## Goal
`Formatter.asJSON` (`internal/cli/format.go`) picks a branch at the top of each
of its four methods (FormatPending, FormatEntry, FormatHistory,
FormatDecision).

Done when Formatter is an interface with jsonFormatter and textFormatter
implementations, and main.go picks one from the --json flag.

Part of Tv45jy. Found by the 2026-11-22 20:25 unsmell run (`.git/unsmell/20261122-202523`) (b1-18).
