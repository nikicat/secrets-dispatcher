---
status: todo
tags: [e2e, demo, refactor, split-protocol]
---
# The pointer state path is spelled in qmpinput.py and demo.sh

## Goal
`~/.cache/secrets-dispatcher-qmpcursor` is qmpinput.py's STATE, and demo.sh deletes it by spelling it again (~demo.sh:473).

Done when demo.sh forgets the position through qmpinput (a `forget` command or flag), so the path lives only in qmpinput.py.

Found by unsmell run 20261210-234123 (`.git/unsmell/20261210-234123/findings/`, finding b2-10, x-9).
