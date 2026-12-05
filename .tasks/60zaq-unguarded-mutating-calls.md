---
status: blocked
deps: [Tgqm39, Tefkvq, Tx67f8]
tags: [security, proxy, approval]
---
# Calls that change items, aliases and collections ask no rule

## Goal
Three Secret Service calls that change the backend's state reach it with no
approval request, so neither a trust rule nor the user sees them.

- `Properties.Set` on an item (`properties.Set`, internal/proxy/handler.go). A
  client can rewrite an item's Label or Attributes. Trust rules match both
  (ADR 0005), so a client can make an item look like one that an approve rule
  covers, and then read it under that rule.
- `Service.SetAlias` (internal/proxy/service.go). A client can point `default`
  at another collection, and every client that writes through the alias
  afterwards writes there.
- `Service.CreateCollection` (internal/proxy/service.go).

Done when each of these is an approval request of its own kind (ADR 0015: a
payload that names what changes), which rules can approve or deny and the user
is asked about otherwise. Tests show that a deny rule stops each one.

## Decisions
- Calls that change what a rule would match must pass the rules themselves,
  or the rules can be bypassed in two steps. (Found by the 2026-11-26 unsmell
  run, re-check 2, while fixing the alias bypasses.)

## State
Split into one task per call, listed below and in deps. Each decides its
own payload; the decision above applies to all three.

- Tgqm39 Properties.Set on an item asks no rule
- Tefkvq SetAlias asks no rule
- Tx67f8 CreateCollection asks no rule
