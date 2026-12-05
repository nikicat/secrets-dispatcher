---
status: todo
tags: [refactor, web]
---
# The web labels request types in four places, and they disagree

## Goal
The request-type label is written in `HistoryEntry.svelte`, twice in
`App.svelte` and in RequestCard's typeBadgeLabel, and they disagree (one
labels unlock and ssh_sign as Secret, another capitalizes the raw type).

Done when one `requestTypeLabels` table in a lib module serves all four
(ADR 0016's kind-to-label table).

Part of Tv45jy. Found by the 2026-11-22 20:25 unsmell run (`.git/unsmell/20261122-202523`) (b15-9).
