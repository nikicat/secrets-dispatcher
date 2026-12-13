---
status: todo
tags: [httpproxy, refactor, long-comment]
---
# APIConfig.Validate's doc states what other types check

## Goal
`APIConfig.Validate` in `internal/httpproxy/proxy.go` has a four-line doc whose
last sentence, "Each field's type checks its own value when the config is
read.", is a fact of the field types, not of Validate.

## Next
Delete that sentence; the error list stays.

Found by unsmell run 20261213-032907 (b4-8).
