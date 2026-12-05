---
status: todo
tags: [refactor, web]
---
# onSnapshot takes nine positional values

## Goal
`onSnapshot` (`web/src/lib/websocket.ts`) takes nine positional values, and
`App.svelte` renames each one again.

Done when onSnapshot receives one parsed snapshot record and App assigns from
its fields. The auto-approve duration default goes with
Tj19e5.

Part of Tv45jy. Found by the 2026-11-22 20:25 unsmell run (`.git/unsmell/20261122-202523`) (b15-12).
