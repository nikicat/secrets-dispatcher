---
status: todo
tags: [e2e, refactor, duplication]
---
# The locator reads an actor's rectangle twice

## Goal
Locate and Dump in `e2e/gnome/vm/locator-extension/extension.js` each read `get_transformed_position()` plus `get_transformed_size()`.

Done when a module-level `rectOf(actor)` does it for both.

Found by unsmell run 20261210-234123 (`.git/unsmell/20261210-234123/findings/`, finding b3-10).
