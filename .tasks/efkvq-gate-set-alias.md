---
status: todo
tags: [security, proxy, approval]
---
# SetAlias asks no rule

## Goal
`Service.SetAlias` (`internal/proxy/service.go`) reaches the backend with no
approval request. A client can point `default` at another collection, and
every client that writes through the alias afterwards writes there.

Done when it is an approval request of its own kind (a payload with the alias
and its old and new target), which rules can approve or deny and the user is
asked about otherwise, and a test shows a deny rule stops it.

## Decisions
- Calls that change what a rule would match must pass the rules themselves,
  or the rules can be bypassed in two steps (from T60zaq).

Part of T60zaq.
