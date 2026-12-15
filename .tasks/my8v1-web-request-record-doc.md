---
status: todo
tags: [web, refactor, restated-code, leaked-reference]
---
# RequestRecord's doc lists its parts and names its extender

## Goal
In `web/src/lib/types.ts`, RequestRecord's comment says it is "the envelope, and the data that its type says" and that "PendingRequest adds what only a pending request has". The first restates the schema, the second names a user. Done when the doc is a one-line link, such as "A request as a history entry carries it (ADR 0016)."

Found by unsmell run 20261215-225314 (finding b1-18).
