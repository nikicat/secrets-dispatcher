---
status: todo
tags: [proxy, refactor, repeated-derivation]
---
# caller builds ResolvedSenderCall three times

## Goal
`internal/proxy/handler.go:96`, `internal/proxy/handler.go:110`, `internal/proxy/handler.go:161`: caller.itemInfo, caller.collectionInfo and caller.resolve each build ResolvedSenderCall(c.sender) for their upstream call; the caller already holds the sender.

Found by unsmell run 20261210-210331 (b6-8).

## Next
- a method caller.upstreamCall() UpstreamCallContext that returns ResolvedSenderCall(c.sender), used at the three sites
