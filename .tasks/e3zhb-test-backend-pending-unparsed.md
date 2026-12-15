---
status: todo
tags: [web, refactor, unparsed-input]
---
# The test backend's pending list is cast, not parsed

## Goal
`web/tests/fixtures/test-utils.mts:806` reads the API's pending list with `(await res.json()) as PendingListResponse`, so the tests trust a body they never check, against ADR 0029. `web/tests/history.spec.ts:63` casts the history list the same way. Since Timestamp parses to a Date, both casts type a string as a Date. Done when both parse with their schemas from `web/src/lib/types.ts`.

## Next
Found by unsmell run 20261216-013337 (b3-14). Replace the cast with `PendingListResponse.parse(...)`, and run the e2e suite.
