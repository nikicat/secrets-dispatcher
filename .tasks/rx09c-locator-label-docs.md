---
status: todo
tags: [e2e, demo, refactor]
---
# The demo locator's "label" means two things

## Goal
`_matchByText` (`e2e/gnome/vm/locator-extension/extension.js`) also matches
`accessible_name` now, but the Locate and ClickButton docs, the extension
header, `demo.sh` and `metadata.json` say "visible label". Locate's doc is 9
lines that narrate the match.

Done when it is `_matchByLabel`, a label is defined once on it (the visible
text, or an icon-only button's accessible name), the docs point at it, and
Locate's doc keeps only the return value and the coordinate space.

Part of Tb94vv. Found by the third re-check of unsmell run 20261120-230709 (`.git/unsmell/20261120-230709/findings/recheck-3.yaml`) (r3-1, r3-2).
