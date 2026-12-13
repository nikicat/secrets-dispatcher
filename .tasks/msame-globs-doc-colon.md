---
status: todo
tags: [refactor, approval, compressed-doc]
---
# The Globs doc joins two ideas with a colon

## Goal
"Alternative globs: a value matches them when it matches at least one." on
`Globs` in internal/approval/operation.go reads as compressed. Found by
unsmell run 20261210-173200 (b5-11).

## Next
"A list of globs. A value matches the list when it matches at least one glob."
