---
status: todo
tags: [httpproxy, refactor, long-function]
---
# forward does three jobs in one body

## Goal
`channelHandler.forward` in `internal/httpproxy/proxy.go` authenticates the request against its route, turns it into operations (refusing unasked what runs none, ADR 0019), asks for approval, and builds the upstream request with the secret. Done when it reads as named steps: authentication (route and authorization, or a refusal), operations (payloads, or a refusal), and upstream (the request with the upstream secret), each with its own test.

## Related
- Tt84px: the refusal's config draft that forward builds.
