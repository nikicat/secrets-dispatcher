---
status: todo
tags: [refactor, e2e, inline-generic-machinery]
---
# leg_trial and leg_approval poll the VM by hand

## Goal
`e2e/gnome/vm/scenario.sh` hand-rolls remote poll loops (`for … seq; sleep 1`)
in `leg_trial` (about lines 263-265) and `leg_approval` (about 338-350), while
`lib.sh`'s `wait_for` already polls a command with a deadline. Found by unsmell
run 20261211-214521 (finding b5-5).

## Next
Turn each loop into `wait_for "<what>" <secs> vmssh '<one check>'`, as
`expect_one_keyring` does.
