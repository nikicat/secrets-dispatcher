---
status: todo
tags: [approval, refactor, unparsed-input]
---
# A push's ref updates are parsed in two places

## Goal
`SignedPush.RefUpdates` (`internal/approval/gpgsign.go`) stays the raw
"old new ref" lines after `SignedObject.Parse`, and `SignedPush.Subject` takes
the last field of each line to list the refs. `internal/httpproxy/git.go`
already parses the same lines into `refUpdate{Ref, Old, New}` with
`parseRefUpdate`. Done when `RefUpdate` and its parser live in `approval`,
`SignedPush.RefUpdates` is `[]RefUpdate` parsed at the edge (a malformed line
makes the object unsignable), `Subject`, `describe` and the wire use it, and
httpproxy uses the same type. Test fixtures that spell "0 1 refs/heads/main"
get real hashes.

Found by unsmell run 20261209-191115 (finding r2-3).
