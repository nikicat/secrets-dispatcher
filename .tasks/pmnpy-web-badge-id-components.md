---
status: todo
tags: [web, refactor, duplication]
---
# Type badges and short request IDs are styled three times

## Goal
The request type badge is styled as .type-badge in RequestCard, .history-type in HistoryEntry and again in App.svelte; the short request id (id.slice(0, 8) with identical .request-id / .history-request-id CSS) is written in RequestCard and HistoryEntry.

## Next
A TypeBadge and a RequestIdTag component (or global classes in app.css) used by all three. Found by unsmell run 20261209-020107 (b2-19, x-6).

## Related
- T4s367: the badges' tints.
