---
status: todo
tags: [refactor, speculative-generality]
---
# randhex.String returns an error that cannot happen

## Goal
`internal/randhex.String` returns `(string, error)` for a failing
`crypto/rand.Read`. Since Go 1.24, `crypto/rand.Read` never returns an error:
it crashes the program instead. So every caller handles an error that never
comes. Done when `String` returns only the string, and its callers drop their
error branches.

Found by unsmell run 20261215-191540 (finding b1-19).

## Next
Change the signature, then each caller (`grep -rn randhex.String`). Its test
and doc follow.
