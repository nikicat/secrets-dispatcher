---
status: todo
tags: [refactor, httpproxy, bug]
---
# The real-gh test runs a gh shim

## Goal
`internal/httpproxy/clients_test.go:167` `TestRealGhThroughGitHubPreset` runs
the first `gh` on `PATH` (`startRealClients` checks it with `exec.LookPath`).
A `gh` shim earlier in `PATH`, as `docs/REMOTE-PROXY.md:315-322` recommends,
runs `secrets-dispatcher run` instead, which fails in the test's environment
with "XDG_RUNTIME_DIR is not set to an absolute path". So the suite fails on a
machine set up as the guide says. Done when the test runs the real `gh` or skips.
Found by unsmell run 20261214-020517 (m-1).

## Next
Options:
- Look `gh` up skipping shell-script binaries (a file starting with `#!`), and
  run it by full path; skip when none is left.
- Look `gh` up with `~/.local/bin` removed from `PATH`.
The first does not depend on where the guide's reader puts the shim.
