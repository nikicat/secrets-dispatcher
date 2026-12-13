---
status: todo
tags: [approval, refactor, long-file]
---
# Rule tests live in types_test.go

## Goal
`internal/approval/types_test.go:36-44`, `internal/approval/types_test.go:69-164`: TestValidateRejectsEmptyParamGlob, TestRuleMatchesOperationAndParams, TestRuleMatchesHTTPOperations, TestRuleParamWithSeveralValues, TestRuleYAML, TestRuleYAML_LegacyKeys, decodeRule and TestConfigRuleResolve test rule.go but live in types_test.go

Found by unsmell run 20261210-210331 (b2-8).

## Next
- move them to rule_test.go
