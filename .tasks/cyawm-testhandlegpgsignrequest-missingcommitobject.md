---
status: todo
tags: [api, refactor, doc-opens-with-name]
---
# TestHandleGPGSignRequest_MissingCommitObject's doc opens with its name

## Goal
`internal/api/gpgsign_test.go:102-104`: The doc of TestHandleGPGSignRequest_MissingCommitObject opens with its own name, and its 'must fail loudly' is a must-phrasing. The line is unchanged.

Found by unsmell run 20261210-210331 (b3-12).

## Next
- 'A request without the raw commit bytes is refused with 400, since it has nothing to sign and nothing to bind the prompt to.'
