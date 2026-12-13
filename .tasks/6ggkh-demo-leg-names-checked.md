---
status: todo
tags: [e2e, refactor, unparsed-input]
---
# Demo and leg names from the command line run unchecked

## Goal
`demo.sh` and `scenario.sh` run their arguments as commands (`"$d"`, `"$leg"`), so any word runs, not only a `demo_*` or `leg_*` function.

Done when each name is checked with `declare -F` against its prefix, and an unknown one dies with the list of valid names.

Found by unsmell run 20261210-234123 (`.git/unsmell/20261210-234123/findings/`, finding b1-17).
