---
status: todo
tags: [refactor, config, long-comment]
---
# Config.WithDefaults's doc is four lines for two jobs

## Goal
`internal/config/config.go:36-39`: the doc runs four lines, over the three-line
limit, because the function fills defaults and merges presets (ADR 0023), each
with its own error contract. Found by unsmell run 20261213-233437 (b2-7).

## Next
Keep the defaults contract here; move the preset merge's doc to the call that
does it (`ServeConfig.withDefaults` or `HTTPAPIEntries.resolve`), leaving
"Errors as HTTPAPIEntries.resolve does" as a pointer.
