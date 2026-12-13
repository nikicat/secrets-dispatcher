---
status: todo
tags: [e2e, demo, refactor, duplication]
---
# Each demo starts and stops its recording by hand

## Goal
Each demo in `e2e/gnome/vm/demo.sh` opens its recording the same way (gui_esc, gui_park, record start, sleep 0.5) and closes it the same way (record stop, then the same tmux and gnome-terminal-server teardown). Only the failure path has a name (`abort_recording`).

Done when `start_recording` and `stop_recording` sit beside `abort_recording`, and the teardown script is written once.

Found by unsmell run 20261210-234123 (`.git/unsmell/20261210-234123/findings/`, finding b1-12).
