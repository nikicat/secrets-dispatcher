---
status: todo
tags: [refactor, approval, compressed-doc]
---
# SSHSignPayload.Description's doc binds "and the host" to its condition

## Goal
"Returns the fingerprint when the target is the comment, and the host." in
internal/approval/text.go can be read as two conditions. Found by unsmell run
20261210-173200 (b5-12).

## Next
"Returns the host, and the key fingerprint when the target names the key by
its comment."
