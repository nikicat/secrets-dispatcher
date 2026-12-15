---
status: todo
tags: [web, refactor, unparsed-input]
---
# The e2e helpers read their ready records by key

## Goal
`web/tests/fixtures/test-utils.mts` (~:642-660) reads the backend's startup record and the push stub's ready record by key with typeof checks, after `parseJSONLine`. zod is the web package's schema library (ADR 0029). Done when each record has a schema, and `parseJSONLine` is gone.

Found by unsmell run 20261215-225314 (finding b3-5).
