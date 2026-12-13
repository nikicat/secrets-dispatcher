---
status: todo
tags: [api, refactor, doc-opens-with-name]
---
# A gpg sign test doc opens with its name

## Goal
`internal/api/gpgsign_test.go:102-104`: Doc opens with TestHandleGPGSignRequest_MissingCommitObject and uses "must fail loudly"; unchanged lines.

Found by unsmell run 20261211-025306 (b7-5).

## Next
// A request without the commit bytes is refused with 400, since there is nothing to sign or to bind the prompt to.
