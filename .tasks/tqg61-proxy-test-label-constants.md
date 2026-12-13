---
status: todo
tags: [proxy, refactor, split-protocol]
---
# TestProxyApprovalRequestCalls spells its item labels twice

## Goal
In `proxy_test.go`, "My Secret" is written in four table rows and in the AddItem call that must match them; "New Item" in the CreateItem row's label and its props.

Done when each label is one constant used by both sides.

Found by unsmell run 20261210-234123 (`.git/unsmell/20261210-234123/findings/`, finding b4-8).
