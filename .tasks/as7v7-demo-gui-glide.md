---
status: todo
tags: [e2e, demo]
---
# gui_press repeats gui_click's locate-and-glide

## Goal
`gui_press` and `gui_click` (`e2e/gnome/vm/demo.sh`) both locate a label and
glide to it, and gui_click's `[[ -n $xy ]]` check is dead.

Done when a `gui_glide <label> <timeout>` serves both and the dead check goes.

Part of Tb94vv. Found by the third re-check of unsmell run 20261120-230709 (`.git/unsmell/20261120-230709/findings/recheck-3.yaml`) (r3-3).
