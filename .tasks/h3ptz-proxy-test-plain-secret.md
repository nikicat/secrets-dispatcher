---
status: todo
tags: [proxy, e2e, refactor]
---

# proxy_test.go builds the same plain secret in nine places

## Goal

`proxy_test.go` builds a `dbustypes.Secret` with content type `text/plain`
in nine places, and a local `secret()` helper exists only inside
`TestProxyApprovalRequestCalls`. Done when one file-level helper, such as
`plainSecret(session, value)`, builds it everywhere but the DH case, which sets
`Parameters`.

Found by unsmell run 20261210-125943 (finding b6-8).
