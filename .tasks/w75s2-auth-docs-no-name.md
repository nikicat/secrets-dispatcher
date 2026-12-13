---
status: todo
tags: [api, refactor, doc-opens-with-name]
---
# Auth docs state a fact, not their own name

## Goal
Four docs in `internal/api/auth_test.go` open with the name they document.
They are the docs of `TestSessionCookieIsNotMasterToken`,
`TestLoginJWTIsSingleUse`, `TestValidateJWTRejectsMissingJti` and
`TestHandleAuthRejectsReplayedToken`. The name repeats the line below and hides
the fact the doc is for.

## Next
Drop the name and keep the fact, for example "A login JWT is redeemed for a
session once. A replay is rejected while the token is still valid." Delete a
doc that has nothing left.
