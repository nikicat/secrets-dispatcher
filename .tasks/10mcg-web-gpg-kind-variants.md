---
status: todo
tags: [web, refactor, algebraic-blindness]
---
# The web's GPGSignInfo fields change meaning with the signed kind

## Goal
`GPGSignInfo` in `web/src/lib/types.ts` has flat fields whose meaning depends on
`kind`: `author` is the author, the tagger or the pusher, `commit_msg` is the
message, the tag's message or the ref updates, and `changed_files` is absent
for a tag or a push. Two of its field comments open with the field's name. The
Go side already has `SignedCommit`, `SignedTag` and `SignedPush`. Done when the
wire carries each kind's fields in its own variant (a discriminated union on
`kind`), in Go and in TypeScript, with the wire golden updated.

Found by unsmell run 20261209-191115 (finding b4-8).
