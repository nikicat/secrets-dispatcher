---
status: todo
tags: [refactor, httpproxy, primitive-obsession]
---
# An item's content type is a bare string

## Goal
`internal/httpproxy/credentials.go:25-29`: `Keeper.Store` takes the item's
content type as a bare `string`; callers pass `pemType` (`credentials.go:65`,
`ca.go:25`) and the literal `"text/plain"` (`credentials.go:117`), and
`secretservice.Client.Store` (`internal/secretservice/client.go:50`) has the same
parameter. `Keeper` also has no doc.
Found by unsmell run 20261214-020517 (b3-11).

## Next
Add `secretservice.ContentType` with two constants (PEM and plain text), take it
in `Keeper.Store`, `Client.Store` and the test fake, and drop `pemType` and the
literal. Give `Keeper` a one-line doc.
