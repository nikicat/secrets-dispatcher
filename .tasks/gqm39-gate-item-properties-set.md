---
status: todo
tags: [security, proxy, approval]
---
# Properties.Set on an item asks no rule

## Goal
`Properties.Set` on an item (`properties.Set`, `internal/proxy/handler.go`)
reaches the backend with no approval request. A client can rewrite an item's
Label or Attributes, which trust rules match (ADR 0005), so it can make an
item look like one that an approve rule covers and then read it under that
rule.

Done when it is an approval request of its own kind (ADR 0015: a payload that
names the item and its new label or attributes), which rules can approve or
deny and the user is asked about otherwise, and a test shows a deny rule stops
it.

## Decisions
- Calls that change what a rule would match must pass the rules themselves,
  or the rules can be bypassed in two steps (from T60zaq).

## Next
Decide the payload, and whether a rule that approves reading an item also
covers relabelling it.

Part of T60zaq.
