---
status: todo
tags: [httpproxy, refactor, long-comment]
---
# New's doc carries its caller's reason

## Goal
`New` in `internal/httpproxy/proxy.go` has a four-line doc that ends "Expects
APIs that pass APIConfigs.Validate, as the config checks when it loads." The
precondition is not in the type, and the clause after it is the caller's
reason.

## Next
Drop "as the config checks when it loads". A validated config type would
carry the precondition instead; that is larger work.

Found by unsmell run 20261213-032907 (b4-10).
