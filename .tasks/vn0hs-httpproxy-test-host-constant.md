---
status: todo
tags: [httpproxy, refactor, split-protocol]
---
# The httpproxy tests spell the test API's host at each use

## Goal
`internal/httpproxy/proxy_test.go` spells "127.0.0.1" 15 times: `proxied` is
called with it in 11 tests, and `loadDraft` and the expected draft spell it
again and must match what `proxied` got. `lookup_test.go` and
`presets_test.go` repeat it too. Done when one constant names the test API's
host and every site uses it.

Found by unsmell run 20261213-032907 (b4-6, x-9).
