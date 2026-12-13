---
status: todo
tags: [httpproxy, refactor, repeated-derivation]
---
# The httpproxy tests build an authenticated request by hand

## Goal
`req.Header.Set("Authorization", bearer(string(clientSecret)))` follows
`newRequest` 8 times in `internal/httpproxy/proxy_test.go`, and more in
`lookup_test.go` and `presets_test.go`. Done when one helper returns a request
that carries the client secret in the Bearer scheme, and every site uses it.

Found by unsmell run 20261213-032907 (b4-7, x-9).
