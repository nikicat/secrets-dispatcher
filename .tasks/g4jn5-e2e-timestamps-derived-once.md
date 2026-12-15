---
status: todo
tags: [web, refactor, repeated-derivation]
---
# The e2e fixtures derive a timestamp from now beside expiresIn

## Goal
`web/tests/fixtures/test-utils.mts` writes `new Date().toISOString()` and `new Date(Date.now() + 300_000).toISOString()` (~:415, :478) beside `expiresIn`, which is that derivation. Done when both use it, or one `timestampIn(ms)` named for both uses.

Found by unsmell run 20261215-225314 (finding b3-8).
