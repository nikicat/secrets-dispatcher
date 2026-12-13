---
status: todo
tags: [web, refactor, duplication]
---
# Deleting a temporary rule reports its failure

## Goal
`handleDeleteRule` in `web/src/App.svelte` (about line 304) swallows every
error from `deleteRule` (`// Ignore`). It also filters `madeRules` itself,
though the `rule_removed` message already does (`App.svelte` about 176,
`internal/api/websocket.go` about 237). Adding a rule from history already
shows its failure in an `.action-error` (`HistoryEntry.svelte`).

Done: the delete button shows its failure the way adding a rule does, and the
list changes only through `rule_removed`.

## Decisions
- Found by unsmell run 20261209-235612, re-check finding r1c-11. Planned rather
  than fixed because the lines predate the run.
