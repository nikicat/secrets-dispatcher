---
status: todo
tags: [web, refactor]
---
# Shared web styles are copied between components

## Goal
The `.history-type*` badge styles are written in both `web/src/App.svelte` and `web/src/lib/HistoryEntry.svelte`, and the monospace font list (`ui-monospace, "SF Mono", Monaco, monospace`) is written about ten times across `web/src`. Done when the badge styles live once in `web/src/app.css` and every monospace site uses one `--font-mono` variable from `:root`.
