---
status: todo
tags: [proxy, refactor, split-protocol]
---
# proxy_test.go spells the session algorithms

## Goal
`openPlainSession` and `openDHSession` in `proxy_test.go` spell "plain" and the DH algorithm name, while `dbus.AlgorithmPlain` and `AlgorithmDH` exist.

Done when both use the constants.

Found by unsmell run 20261210-234123 (`.git/unsmell/20261210-234123/findings/`, finding b4-7).
