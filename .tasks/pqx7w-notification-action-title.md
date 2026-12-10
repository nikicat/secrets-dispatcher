---
status: todo
deps: [T5bh87]
tags: [notification]
---
# A notification's title is the action and its first line the subject and target

## Goal
Part of Tf02ak. The title is the action. The first line of the body is
`<b>subject · target</b>`: the process chain or remote client, then the
target. The description follows below it, escaped as ADR 0007 requires.
`senderHeader` and `formatBody` in `internal/notification/body.go` change
to match.
