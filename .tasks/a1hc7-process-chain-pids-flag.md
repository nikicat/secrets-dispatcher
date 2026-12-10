---
status: todo
tags: [notification, refactor]
---

# formatProcessChain takes a bool that picks a branch

## Goal

`formatProcessChain(chain, showPIDs bool)` (`internal/notification/body.go`)
uses the bool only to pick a branch, and the slow-call body calls it as
`formatProcessChain(..., false)`. Done when two named functions, such as
`processChainNames` and `processChainWithPIDs`, replace it, and
`formatBody` picks one by `h.showPIDs`.

Found by unsmell run 20261210-125943 (finding b6-4).
