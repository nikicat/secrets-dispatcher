---
status: todo
tags: [httpproxy, refactor, long-function]
---
# LookupConfig.resolve runs every load check inline

## Goal
`LookupConfig.resolve` in `internal/httpproxy/lookup.go` is about 46 lines of inline checks: the params, the sample request chain (sampleRequest, newHTTPRequest, aliases.read, invocations) and the format checks. Each new feature adds a step to it. Done when it reads as its steps.

## Next
- Extract the sample chain as a lookup method that returns the httpRequest the load checks match, and the format checks as their own method (unsmell run 20261214-210143, finding b1-21).
