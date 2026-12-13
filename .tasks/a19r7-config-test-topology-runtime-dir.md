---
status: todo
tags: [refactor, config, repeated-derivation]
---
# Config tests rebuild the same topology and runtime dir

## Goal
`internal/config/config_test.go:300-532`: `topology(SessionBus{}, Sockets{Dir:
"/run/socks"})` is built in 8 cases of `TestResolveValidates`, and
`t.Setenv("XDG_RUNTIME_DIR", "/run/user/1000")` with its derived socket path
`/run/user/1000/secrets-dispatcher/sockets` recurs in 6 tests. Found by unsmell
run 20261213-233437 (b2-11).

## Next
A package-level `validTopology` for the cases that do not vary it, and a helper
`setRuntimeDir(t) RuntimeDir` whose `ClientsDownstream` gives the expected path.
