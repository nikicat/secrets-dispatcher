---
status: todo
tags: [web, refactor, primitive-obsession]
---
# The e2e fixtures take strings where domain types exist

## Goal
In `web/tests/fixtures/test-utils.mts`, `TestBackend.resolve(id)` and `historyRow(page, id)` take a string for a RequestID, `createGPGSignRequest`'s client is a ClientName, and `expiresIn` returns a Timestamp. Done when they use those types.

Found by unsmell run 20261215-225314 (finding b3-6).
