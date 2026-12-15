---
status: todo
deps: [Tvtkdz]
tags: [web, refactor, unparsed-input]
---
# The HTTP API client parses each response body

## Goal
`web/src/lib/api.ts` casts each response body (`response.json() as T`) and
each error body (`as ErrorResponse`) with no check. Done when each call
parses its body with the response's zod schema, and a body that fails is an
error of the call (ADR 0029). Part of T5mx5r.

## Next
Give each API call its response schema, reusing the WebSocket schemas for
`PendingRequest` and the rest.
