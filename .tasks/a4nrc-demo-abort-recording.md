---
status: todo
tags: [e2e, demo, refactor]
---
# The VM demos abort a recording through one function

## Goal
Each demo in `e2e/gnome/vm/demo.sh` repeats its failure path (lines 305-310,
325-331, 375-383, 412-417). It stops the recording, renames the video to
`*-failed`, kills tmux and runs its own cleanup, then dies. Four copies drift
apart, and a new demo copies a fifth.

## Next
Add `abort_recording <video> <cleanup> <message>` to demo.sh, and call it
from each demo.
