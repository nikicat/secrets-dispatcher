---
status: todo
tags: [docs, tests]
---
# The mock Secret Service's docs are tautologies

## Goal
25 docs in `internal/testutil/mockservice.go` open with their declaration's
name, mostly tautologies ("Lock locks the collection"); the package doc lists
what it provides; body comments restate the next line ("Export Service
interface", "Request the bus name").

Done when the tautologies and restating comments are gone and only the facts
remain in verb-first form: SearchItems lists matches as locked while the
collection is locked; Unlock returns a prompt instead of unlocking while
locked, as gnome-keyring does; GetSecret errors IsLocked while locked.

Part of Tv45jy. Found by the 2026-11-22 20:25 unsmell run (`.git/unsmell/20261122-202523`) (b13-6, b13-7).
