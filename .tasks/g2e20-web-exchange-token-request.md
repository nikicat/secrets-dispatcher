---
status: todo
tags: [web, refactor, duplication]
---
# exchangeToken repeats request()'s fetch setup

## Goal
`exchangeToken` in `web/src/lib/api.ts` writes its own fetch with the credentials and Content-Type that `request` already sets. Done when it calls `request(ActionResponse, "/auth", …)` and maps an ApiError to false.

Found by unsmell run 20261215-225314 (finding b2-9).
