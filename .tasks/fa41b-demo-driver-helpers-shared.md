---
status: todo
tags: [e2e, demo, refactor, duplication]
---
# The demo drivers share their helpers

## Goal
`e2e/gnome/vm/demo-driver.sh` and `demo-driver-install.sh` each define the
same six helpers: `type_cmd`, `wait_for`, `owner_is`, `place`, `open_window`
and `swap_fixed`. The copies are identical today, so a fix to one misses the
other. Done when each is defined once.

## Next
Put them in a `demo-driver-lib.sh` beside the drivers, source it from both,
and have `demo.sh` copy it into the VM with the drivers (`demo.sh:179`). Run
`make demo` once.

Found while fixing Tf7z8v.
