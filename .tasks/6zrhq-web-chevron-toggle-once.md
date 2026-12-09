---
status: todo
tags: [refactor, web]
---
# App.svelte writes the section toggle twice

## Goal
The collapsible section header in `web/src/App.svelte` (a `history-toggle`
button with a title and a chevron SVG) is written twice: for Recent Activity
and for Config Rules.

Done when both sections use one snippet or component for the toggle, given
the title and the open flag.

Found by the 2026-11-22 20:25 unsmell run (`.git/unsmell/20261122-202523`) (b15-11).
Recent Activity itself already renders once (01c628c).
