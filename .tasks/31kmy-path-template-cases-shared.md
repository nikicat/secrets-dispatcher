---
status: todo
tags: [presets, refactor, duplication]
---
# Go and Python each decide which path a template matches

## Goal
`scripts/presets/paths.py` re-implements `httpproxy.PathTemplate` matching so that check-presets can place operations and report one an earlier one hides (ADR 0019, first match decides). The two are kept in step only by separate test tables, and the trailing empty `{name*}` change had to be made in both. Done when one table of cases pins both.

## Next
- A shared fixture file of (template, request path, matches, params) cases that `pathtemplate_test.go` and `scripts/presets/tests/test_paths.py` both read (unsmell run 20261214-210143, b5-16, cross-2).
- Alternative: check-presets asks the Go matcher (a small `go run` helper) instead of mirroring it.
