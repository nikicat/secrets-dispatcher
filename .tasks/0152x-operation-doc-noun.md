---
status: todo
tags: [proxy, refactor]
---
# The Operation doc calls it an action

## Goal
`internal/httpproxy/operation.go:38-39`: The Operation doc opens "An action of an API". In this domain "action" is approval.Action, and since the changeset Operation embeds TextTemplates, so Operation.Action is its action template. The doc's noun now names one of the type's own fields. The line is unchanged.

Found by unsmell run 20261211-025306 (b2-8).

## Next
// A call that an API serves, such as issues.comment. A proxied request reaches the approver only as one of its API's operations (ADR 0019).
