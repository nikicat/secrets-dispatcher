---
status: todo
deps: [T2r1fm]
tags: [web, refactor, data-clump]
---
# Time formatting travels as App props

## Goal
web/src/App.svelte passes formatTime, toggleTimeFormat and tick together into HistoryEntry (a data clump), and time formatting is split between App (formatRelativeTime, formatAbsoluteTime) and RequestCard (formatDurationShort, updateTimeLeft). HistoryEntry's details add a third format, an inline toLocaleString of resolved_at.

## Next
A web/src/lib/time.ts holding the formats and a shared clock/format-mode store, imported where needed; HistoryEntry's props lose the three. Found by unsmell run 20261209-020107 (b2-17, b2-16).

## Related
- Tpmnpy also changes HistoryEntry's props and markup.
