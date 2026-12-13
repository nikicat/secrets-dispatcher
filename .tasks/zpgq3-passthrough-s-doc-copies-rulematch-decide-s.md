---
status: todo
tags: [approval, refactor, duplicated-knowledge]
---
# Passthrough's doc copies RuleMatch.decide's error contract

## Goal
`internal/approval/manager.go:404-407`: Passthrough's doc spells out RuleMatch.decide's error contract ("Errors with ErrDeniedByRule or ErrIgnored, wrapped with the rule's name, when a deny or ignore rule matches"). settleByRule, two functions down at manager.go:417, points to the owner instead. The lines are unchanged.

Found by unsmell run 20261210-210331 (b1-10).

## Next
- "Errors as RuleMatch.decide does." in place of the copied contract
