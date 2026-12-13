---
status: todo
tags: [e2e, refactor, duplication]
---
# scenario.sh writes die and wait_for out by hand

## Goal
`e2e/gnome/vm/scenario.sh` writes `echo "error: …" >&2; exit 1` nine times and polls in `wait_owner` by hand, while `lib.sh` holds `die` and `wait_for`.

Done when scenario.sh calls them.

Found by unsmell run 20261210-234123 (`.git/unsmell/20261210-234123/findings/`, finding b1-9).
