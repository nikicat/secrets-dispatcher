---
status: todo
tags: [e2e, demo, docs]
---
# demo.sh's function docs open with their names

## Goal
Ten function docs in `e2e/gnome/vm/demo.sh` (lines ~70-415) open with the function's name; `gui_click`'s and `make_webp`'s run 8 lines of history and mechanism. `qmp`'s doc copies qmpinput's command list and misses `park`.

Done when each keeps only its contract or a linked decision (unsmell's "A doc carries the design"), and `qmp`'s doc points at qmpinput.py instead of listing commands.

Found by unsmell run 20261210-234123 (`.git/unsmell/20261210-234123/findings/`, finding b1-14, x-8).
