---
status: todo
tags: [e2e, docs]
---
# scenario.sh credits demo.sh with demo-stage.sh's settings

## Goal
`e2e/gnome/vm/scenario.sh:126` says "Same runtime settings demo.sh uses." demo.sh sets neither idle-delay nor lock-enabled; demo-stage.sh does.

Done when the comment names demo-stage.sh, or goes.

Found by unsmell run 20261210-234123 (`.git/unsmell/20261210-234123/findings/`, finding b1-15).
