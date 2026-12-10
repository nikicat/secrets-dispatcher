---
status: todo
tags: [e2e, refactor]
---
# The VM demo and scenario scripts share their helpers

## Goal
`log`, `vmssh` and `reboot_and_wait` are defined twice, in
`e2e/gnome/vm/demo.sh` and `e2e/gnome/vm/scenario.sh`. The copies are the
same, except that demo.sh's `reboot_and_wait` calls `$RUN ssh` where
scenario.sh calls `vmssh`. A fix to one copy misses the other.

## Next
Put the three in `e2e/gnome/vm/lib.sh`, and source it from both scripts.
