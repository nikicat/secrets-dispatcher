---
status: todo
tags: [approval, refactor, misplaced-rule]
---
# SenderInfo.invokerExe sits beside SenderInfo

## Goal
`SenderInfo.invokerExe` is a method of `SenderInfo`, which lives in
`internal/approval/types.go`. It is defined in `manager.go` (lines 432-443),
though the Manager never calls it. Its callers are `ProcessMatcher.matches` in
types.go and the rule matching in rule.go. A reader of `SenderInfo` does not
find it next to the type.

## Next
Move `invokerExe` into types.go beside `SenderInfo`.
