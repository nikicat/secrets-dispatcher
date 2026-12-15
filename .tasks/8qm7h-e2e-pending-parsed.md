---
status: todo
tags: [web, refactor, unparsed-input]
---
# The e2e fixture casts the pending list

## Goal
`pending()` in `web/tests/fixtures/test-utils.mts` (~:810) casts the body of GET /api/v1/pending `as PendingListResponse`, while the client's `getPending` parses it with that schema. Done when the fixture parses it too: `PendingListResponse.parse(await res.json()).requests`.

Found by unsmell run 20261215-225314 (finding b3-7, x-5).
