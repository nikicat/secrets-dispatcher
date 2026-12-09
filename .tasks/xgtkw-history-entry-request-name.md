---
status: todo
tags: [web, refactor]
---
# HistoryEntry names its request two ways

## Goal
web/src/lib/HistoryEntry.svelte derives `request = entry.request`, but its older markup still spells `entry.request` (badges, request id, summary, ProcessChain, auto-approve button).

## Next
Use `request` everywhere in the component. Found by unsmell run 20261209-020107 (b2-18).
