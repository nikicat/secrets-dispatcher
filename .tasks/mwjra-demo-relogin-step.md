---
status: todo
tags: [e2e, demo, refactor, mixed-altitude]
---
# demo_install writes the relogin inline

## Goal
`demo_install` in `e2e/gnome/vm/demo.sh` orders named steps but writes the relogin's detail inline: the gnome-shell pid poll (pgrep spelled twice) and the locator readiness poll.

Done when the relogin (logout clicks, new shell, wait-desktop, locator ready, re-park) is one named step that uses lib.sh's `wait_for`.

Found by unsmell run 20261210-234123 (`.git/unsmell/20261210-234123/findings/`, finding b1-13).
