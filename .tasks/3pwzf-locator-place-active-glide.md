---
status: todo
tags: [e2e, refactor, mixed-altitude]
---
# PlaceActive writes its clone glide inline under a 15-line doc

## Goal
PlaceActive's doc in `e2e/gnome/vm/locator-extension/extension.js` (~73-136) narrates the clone glide and repeats its animation note; the body sets up Clutter.Clone and ease options between the move steps.

Done when a `glide(actor, from, to)` owns the clone and its reason, and PlaceActive's doc keeps its contract (moves the focused window; false when nothing has focus) and when it animates.

Found by unsmell run 20261210-234123 (`.git/unsmell/20261210-234123/findings/`, finding b3-12).
