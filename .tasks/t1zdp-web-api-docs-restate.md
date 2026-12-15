---
status: todo
tags: [web, refactor, restated-code]
---
# The API client's function docs restate their names

## Goal
The exported functions in `web/src/lib/api.ts` carry docs such as "Approve a pending request by ID." and "Get the list of pending approval requests.", which restate their names. Done when they are deleted, and getStatus keeps only its (b) fact: "Returns null when the session is not authenticated."

Found by unsmell run 20261215-225314 (finding b2-11).
