---
status: todo
tags: [docs, tests, cli]
---
# cli's package doc is stale and its format tests repeat their setup

## Goal
- The package doc of `internal/cli` says it "provides a client for the
  secrets-dispatcher API", stale since the API client moved to apiclient.
- `internal/cli/format_test.go`: tests build a strings.Builder and a text
  Formatter and call one Format method with the same four lines.

Done when the package doc says what cli is now (the CLI's reads and decisions
over the daemon API, and their output), or goes, and the tests share small
format helpers with `require.NoError`.

Part of Tv45jy. Found by the 2026-11-22 20:25 unsmell run (`.git/unsmell/20261122-202523`) (b1-19, b1-26).
