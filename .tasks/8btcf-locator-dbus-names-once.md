---
status: todo
tags: [e2e, demo, refactor, split-protocol]
---
# The locator's D-Bus names are spelled in five places

## Goal
The locator's bus name, object path and interface are spelled in extension.js, three times in demo.sh and in both drivers' PlaceActive call. A drift fails quietly: the call times out with its error swallowed.

Done when each side names them once: a LOCATOR variable in demo.sh, and one in the drivers' shared lib (Tfa41b).

Found by unsmell run 20261210-234123 (`.git/unsmell/20261210-234123/findings/`, finding b1-18, x-1).
