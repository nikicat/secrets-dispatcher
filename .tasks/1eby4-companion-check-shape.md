---
status: todo
tags: [refactor, companion]
---
# companion.Check is one long function over a two-meaning result

## Goal
- `CheckResult.Message` (`internal/companion/check.go`) holds a confirmation
  when Pass is true and a fix hint otherwise, as its trailing comment
  explains.
- `Check` is 88 lines with numbered section comments, and writes the same
  directory-exists check three times (four with the unit file).

Done when a result is a pass or a failure (variants with String methods), and
Check is a list of named checks built on a `checkDirExists` helper, with no
numbered comments.

Part of Tv45jy. Found by the 2026-11-22 20:25 unsmell run (`.git/unsmell/20261122-202523`) (b14-15, b14-16).
