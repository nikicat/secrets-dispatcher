---
status: todo
tags: [refactor, proxy]
---
# SenderInfoResolver.local's doc explains its nil state

## Goal
`SenderInfoResolver.local` (`internal/proxy/senderinfo.go`) is nil for a
forwarded bus, its doc says so, and Resolve branches on the nil.

Done when the resolver takes an explicit scope: a local scope (with the chain
reader) that fills the unit and chain, or a forwarded scope that fills
nothing. The Forwarded test builds a forwarded scope instead of nilling a
field. Coordinate with Tkg7tz, which reshapes what Resolve fills.

Part of Tv45jy. Found by the 2026-11-22 20:25 unsmell run (`.git/unsmell/20261122-202523`) (b12-11).
