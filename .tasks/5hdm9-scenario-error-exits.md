---
status: todo
tags: [refactor, e2e, duplication]
---
# scenario.sh exits on errors by hand where lib.sh has die

## Goal
Older legs in `e2e/gnome/vm/scenario.sh` fail with `echo … >&2; exit 1`
(about lines 68-70, 183-186, 242-245, 343-353), while newer code uses
`lib.sh`'s `die`. Found by unsmell run 20261211-214521 (finding b5-21).

## Next
Replace each hand-written error exit with `die "<message>"`.
