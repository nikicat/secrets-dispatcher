---
status: todo
tags: [proxy, presets, adr-0019]
---
# A Linear preset, filled from Linear's GraphQL schema

## Goal
A preset for Linear's API, so a Linear client (its CLI, an MCP server or scripts) gets its API key through the proxy and each request reaches the approver with its meaning (ADR 0019, ADR 0023). Done when `preset: linear` works for the client in use, and `scripts/check-presets.py` checks the preset against Linear's schema and `--write` fills it, as it does for GitHub (Tvmmvn).

## Next
- Linear's API is GraphQL only, at `https://api.linear.app/graphql`, authenticated by a personal API key (`Authorization: <key>`) or OAuth. Its schema is public. Capture which client is used and the requests it makes.
- Every request is `POST /graphql`, so operations are GraphQL root fields: queries pass as reads, and each mutation is an operation that waits. A mutation names what it acts on by id, so decide how its target is named: a lookup per kind (issue identifier such as ENG-123, project, team), as the GitHub preset's lookups do.
- Decide which mutations are denied, such as API key and OAuth app creation, and webhook secrets.

## Related
- T9ftaj: generating GitHub's GraphQL mutations meets the same target question.
