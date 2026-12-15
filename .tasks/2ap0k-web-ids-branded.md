---
status: todo
tags: [web, refactor, primitive-obsession]
---
# The web schemas do not tell one id or name from another

## Goal
Every named id and name schema in `web/src/lib/types.ts` (RequestID, RuleID, RuleLabel, ClientName, RequesterName, SessionName, OperationName and the rest) is a bare `z.string()` or `z.number()`, so TypeScript accepts a RuleID where a RequestID is meant. Done when the ones whose mix-up matters are distinct types.

Found by unsmell run 20261215-225314 (finding b1-3).

## Next
Brand them with zod's `.brand()`. Values the client builds itself (URL params, test fixtures) then go through `Schema.parse`, and the generated goldens (`web/tests/wire-golden.ts`) need input types or a parse. Decide which aliases to brand first.
