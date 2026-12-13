---
status: todo
tags: [httpproxy, refactor, long-comment]
---
# APIConfigs.Validate's doc mixes its errors, a decision and its return

## Goal
`APIConfigs.Validate` in `internal/httpproxy/proxy.go` has a four-line doc:
the errors, why names and hosts are unique (ADR 0014), and "at is the index
of the failing API".

## Next
Keep the errors and the cited decision in plain sentences, and let the named
result say what `at` is, so the doc fits three lines.

Found by unsmell run 20261213-032907 (b4-9).
