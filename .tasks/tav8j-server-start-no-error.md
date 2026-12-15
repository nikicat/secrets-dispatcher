---
status: todo
tags: [api, refactor, speculative-generality]
---
# Server.Start returns an error that is always nil

## Goal
`internal/api/server.go` `Server.Start` only starts goroutines and returns nil, yet its callers check the error. Done when Start returns nothing and the callers drop the checks.

## Next
Change the signature and its callers in `main.go` and the tests. Found by unsmell run 20261215-121042 (b2-18).
