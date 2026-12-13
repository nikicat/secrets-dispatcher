---
status: todo
tags: [e2e, refactor, split-protocol]
---
# ClickButton emits a magic button number

## Goal
`btn.emit('clicked', 1)` in `e2e/gnome/vm/locator-extension/extension.js` explains its 1 in a trailing comment.

Done when it passes `Clutter.BUTTON_PRIMARY` and the comment goes.

Found by unsmell run 20261210-234123 (`.git/unsmell/20261210-234123/findings/`, finding b3-13).
