---
status: todo
tags: [rules, adr-0019]
---
# Every trust rule states its action; matcher fields take several values

## Goal
ADR 0019. A trust rule without `action` fails to load (today an omitted action approves). A matcher field may list several values, and the rule matches when any of them does: at least `client` and `http.operation`, e.g. `client: [remote:laptop, remote:ci]`.

## Decisions
- Several values combine with OR (ADR 0019).

## Next
Decide which other fields take lists (process.exe? secret.label?), update docs/TRUST-RULES.md, the secrets-rule skill and the web TrustRule type.
