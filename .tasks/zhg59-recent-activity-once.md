---
status: todo
tags: [web]
---
# The Recent Activity section is written twice

## Goal
web/src/App.svelte writes the Recent Activity section (toggle, chevron svg, grouped list with its key) twice, byte for byte: once after the empty state and once after the pending list.

## Next
A historySection snippet rendered once below both branches. Found by unsmell run 20261209-020107 (b3-6).
