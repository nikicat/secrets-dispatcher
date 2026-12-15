---
status: todo
deps: [Tvtkdz, Tzx12k, T0gtqe]
tags: [web, refactor, unparsed-input]
---
# The web client parses every JSON message it receives

## Goal
Every JSON message the web client receives is parsed with a zod schema where
it arrives, and each received type is `z.infer` of its schema
([ADR 0029](../docs/adr/0029-the-web-client-parses-what-it-receives.md)).

## State
One subtask per boundary. Tvtkdz (WebSocket) comes first: its schemas cover
almost every type in `web/src/lib/types.ts`, and the other two reuse them.
