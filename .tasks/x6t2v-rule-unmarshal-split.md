---
status: todo
tags: [approval, refactor, long-function]
---
# ConfigRule.UnmarshalYAML reads old keys inline

## Goal
`internal/approval/rule.go:533-585`: UnmarshalYAML's doc is five lines; the cause is that the function decodes, migrates gpg.sign and reads the ADR 0020 legacy keys inline (pre-existing).

Found by unsmell run 20261211-025306 (b5-13).

## Next
extract the legacy-key reading into func (k ruleKeys) legacyRule() (Rule, error) (or similar), leaving UnmarshalYAML as decode, splitGPGSign, legacy step; each doc then fits two lines.
