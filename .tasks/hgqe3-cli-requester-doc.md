---
status: todo
tags: [cli, refactor, compressed-doc]
---

# The CLI's requester doc joins two ideas with a colon

## Goal

`details.requester` (`internal/cli/format.go`) reads "Writes who asks: the
requester's name and kind, then what its sender is." It joins a second idea
with a colon and retells the body. Done when it reads as one plain sentence,
such as "Writes the requester's name, with a note for an SSH agent or a remote
host, and its sender.", or has no doc.

Found by unsmell run 20261210-125943 (finding b5-7).
