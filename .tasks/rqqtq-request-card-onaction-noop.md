---
status: todo
tags: [web, refactor]
---
# RequestCard's onAction is a no-op

## Goal
web/src/App.svelte's handleAction does nothing (its comment says it refreshes the UI) and is passed as RequestCard's onAction at two sites.

## Next
Delete handleAction, and make RequestCard's onAction optional or remove it. Found by unsmell run 20261209-020107 (b3-8).
