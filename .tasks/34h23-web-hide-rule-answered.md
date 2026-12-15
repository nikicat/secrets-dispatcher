---
status: todo
tags: [web]
---
# The web history hides requests that a rule answered, by default

## Goal
Most history entries are requests that a trust rule approved or denied
without asking (`by.kind === "rule"`, see `HistoryEntry` in
`web/src/lib/types.ts`). They bury the requests that a person decided. By
default the history shows only those, with a toggle that brings the
rule-answered ones back. Done when the default view leaves them out and the
toggle (remembered like the other settings in `web/src/lib/settings.ts`)
shows them.

## Next
Decide whether `settled` entries (repeats settled together with an earlier
answer) count as auto-answered too. They are grouped with rule entries in
`historyGroupParts` (`web/src/App.svelte`).
