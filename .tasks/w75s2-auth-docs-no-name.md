---
status: todo
tags: [api, refactor]
---
# Auth docs state a fact, not their own name

## Goal
Five docs in `internal/api` open with the name they document. They are the
`Auth.sessions` field doc in auth.go ("sessions holds ...") and the docs of
`TestSessionCookieIsNotMasterToken`, `TestLoginJWTIsSingleUse`,
`TestValidateJWTRejectsMissingJti` and `TestHandleAuthRejectsReplayedToken`
in auth_test.go. The name repeats the line below and hides the fact the doc is
for.

## Next
Drop the name and keep the fact, for example "The live browser session IDs.
Membership is the only session check." Delete a doc that has nothing left.
