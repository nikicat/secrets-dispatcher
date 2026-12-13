---
status: todo
tags: [web, refactor, duplicated-knowledge]
---
# Tints are hard-coded rgba that drift from the palette

## Goal
HistoryEntry, RequestCard and App.svelte write tints as rgba(59, 130, 246, 0.1) and rgba(239, 68, 68, 0.1). The first does not match --color-primary (#4a9eff), and both differ from the color-mix(in srgb, var(--color-danger) 10%, transparent) form used beside them.

## Next
color-mix(in srgb, var(--color-…) 10%, transparent) everywhere. Found by unsmell run 20261209-020107 (b2-20, x-7).

## Related
- Tpmnpy: the badge components these tints belong to.
