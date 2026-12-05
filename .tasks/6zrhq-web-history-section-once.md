---
status: todo
tags: [refactor, web]
---
# App.svelte renders Recent Activity twice

## Goal
The Recent Activity section in `web/src/App.svelte` is written twice (under
the empty state and under the pending list), and its chevron SVG a third time
for Trust Rules.

Done when the history section renders once after the requests-or-empty
branch (a snippet or a component) with a shared chevron toggle.

Part of Tv45jy. Found by the 2026-11-22 20:25 unsmell run (`.git/unsmell/20261122-202523`) (b15-11).
