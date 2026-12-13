---
status: todo
tags: [refactor, config, narrating-doc]
---
# TopologyConfig.validate's doc lists every error branch

## Goal
`internal/config/config.go:237-239`: the doc enumerates each error (no bus
type, no path, no client name, two buses serving the same clients); no caller
tells them apart, so it narrates the body. Found by unsmell run
20261213-233437 (b2-12).

## Next
"Errors when the topology is inconsistent, such as two buses that would serve
the same clients.", or the shortest contract the caller uses.
