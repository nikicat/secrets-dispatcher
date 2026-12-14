---
status: todo
tags: [proxy, presets, adr-0019]
---
# GitHub's GraphQL mutations are declared from the schema

## Goal
`scripts/check-presets.py --write` declares every GitHub REST operation, but a GraphQL mutation is still declared by hand, so an undeclared one is refused. Done when the check reports the schema's mutations that the preset lacks and `--write` adds them.

## Decisions
- 2026-12-14: Only reads that return secret values wait or are denied; secret names and metadata are approved (Tvmmvn).

## Next
- Each `graphql.*` mutation must name its target (TestGitHubMutationsNameTheirTarget), and a mutation names what it acts on only by a node id. Decide how a generated mutation names its target: a generic node lookup by the input's first `ID!` field, or the lookups the preset already has.

## Related
- ADR 0023 ends with "Generating a preset's operations from published specs (Tvmmvn) writes the embedded file". This task does that for the mutations; the REST operations are already done.
