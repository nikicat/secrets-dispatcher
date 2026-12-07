---
status: todo
tags: [rules, adr-0019]
---
# Every rule states its action; client takes several values

## Goal
ADR 0019. A trust rule without `action` fails to load (today an omitted action approves). A matcher field may list several values, and the rule matches when any of them does: at least `client`, e.g. `client: [remote:laptop, remote:ci]`.

## Decisions
- Several values combine with OR (ADR 0019).

## State
ADR 0020 made `operation` and every `params.<name>` a list of globs
(`approval.Globs`, which reads one glob or a list). Still open: a required
`action`, and a list for `client` (and maybe the `process` fields).

## Next
Make `Rule.Client` an `approval.Globs`; refuse a rule without `action`; update
docs/TRUST-RULES.md, the secrets-rule skill and the web `Rule` type.
