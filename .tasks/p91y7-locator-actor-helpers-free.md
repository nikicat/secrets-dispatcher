---
status: todo
tags: [e2e, refactor, misplaced-rule]
---
# The locator's actor helpers are methods that never use this

## Goal
`_textOf` and `_clickableAncestor` in `e2e/gnome/vm/locator-extension/extension.js` take one actor and never touch `this`.

Done when they are module-level `textOf(actor)` and `clickableAncestor(actor)`.

Found by unsmell run 20261210-234123 (`.git/unsmell/20261210-234123/findings/`, finding b3-11).
