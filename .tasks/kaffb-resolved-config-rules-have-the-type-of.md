---
status: todo
tags: [approval, refactor, primitive-obsession]
---
# Resolved config rules have the type of unresolved ones

## Goal
`internal/approval/manager.go:97-98`, `internal/approval/manager.go:83`: ManagerConfig.Rules is documented "The rules from the config, resolved." That invariant is not in its type, []ConfigRule, the same type ResolveRules (rule.go:98) takes unresolved. The lines are unchanged.

Found by unsmell run 20261210-210331 (b1-9).

## Next
- ResolveRules returns a distinct type (for example ResolvedRules or []ResolvedRule) that ManagerConfig.Rules and Manager.configRules hold, and the doc goes
