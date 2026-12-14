---
status: todo
tags: [rules, adr-0019, primitive-obsession]
---
# A rule's process fields take one glob each

## Goal
ADR 0019 says a matcher field may list several values, any of which matches.
`client`, `operation` and `params.<name>` do (`approval.Globs`), but the
fields of `approval.ProcessMatcher` (`invoker`, `exe`, `name`, `args`, `cwd`,
`unit`) still take one `Glob` each, so a rule for two executables has to be
written twice. Task Tqmqyj left this open ("maybe the process fields").

## Next
Decide whether the process fields follow ADR 0019. If they do, make each a
`Globs`, keeping ADR 0005's chain semantics (an approve rule needs every
process value to match, a deny rule any one), and update docs/TRUST-RULES.md,
the secrets-rule skill and the web `ProcessMatcher` type.
