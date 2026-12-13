---
status: todo
tags: [api, refactor, duplication]
---
# The API mirrors the approval types instead of marshalling them

## Goal
`internal/api/types.go` keeps `Record`, `Pending` and `History`, which mirror
`approval.Request`, `approval.Pending` and `approval.HistoryEntry`, with
`convertRequest`/`convertPending`/`convertHistoryEntry` one way and
`Record.UnmarshalJSON` (with `payloadDecoders`) back, which only Go tests use
to decode the daemon's answers into payloads; the CLI keeps the data as raw
JSON. Besides, `ActionStatus` (approved, denied, cancelled) restates
`Resolution`, and the WebSocket messages split one "request ended" event into
resolved, expired and cancelled messages by resolution.

Done when:
- the approval types marshal themselves in ADR 0016's shape, and only
  `internal/apiclient` keeps a decode-side type (with data as raw JSON for a
  client that passes it on);
- the action endpoints and the WebSocket send one "ended" event that carries
  the request's decision, in place of `ActionStatus` and the per-resolution
  messages; ADR 0016, `web/src/lib/types.ts` and the wire golden follow.

## Related
- Tahr82: added `Decision` and `by` on the wire.
- Tamhex: gpg signing on top of the decision flow, which the gpg request-end
  messages depend on.
