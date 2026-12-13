---
status: todo
tags: [approval, gpg, refactor, misleading-name]
---

# A gpg request's audit line logs every subject as a commit

## Goal

`SignRequest.LogAttrs` (`internal/approval/gpgsign.go`) logs
`Signed().Subject()` under the key `commit` for every kind, so a tag's subject
or a push's ref list reads as a commit in the journal. Done when the key says
what it holds, such as `subject`, with the signed kind beside it if useful.

## Next

Rename the key, and check that nothing greps the journal for `commit=`.

Found by unsmell run 20261210-125943 (finding b2-5).
