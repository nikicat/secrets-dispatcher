---
status: todo
tags: [approval, refactor, misleading-name]
---
# A temporary rule has one name in code and docs

## Goal
A rule that an approval makes has three names. The code says `MadeRule`,
`ListMadeRules` and `AddMadeRuleForTest`. The lookup says
`CheckApprovalRules`, with tests named `TestApprovalRule_*`. The docs and
ADR 0004 say "temporary rule", as does `MadeRule`'s own doc
(`internal/approval/rule.go:47`). A reader has to learn that the three are one
thing.

## Next
Rename to the ADR's term: `TemporaryRule`, `CheckTemporaryRules`,
`ListTemporaryRules` and the test helpers and test names. The names cross into
`internal/api` (websocket, handlers, gpgsign). Decide whether the wire key
`made_rules` and the web types follow, or stay as they are.
