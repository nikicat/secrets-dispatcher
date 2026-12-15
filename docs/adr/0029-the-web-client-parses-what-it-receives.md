# ADR 0029: the web client parses every JSON message it receives

Date: 2026-12-15 · Status: accepted

## Context

The web client casts each JSON message it receives to a hand-written
TypeScript type: WebSocket messages, HTTP API responses, Web Push bodies and
messages posted to the service worker. A cast checks nothing. When the daemon
changes its wire format, the client fails where a field is first read, far
from the cause, or shows wrong data without failing. The last change to a
WebSocket message, which dropped `auto_approve_duration_seconds` and added
`by`, was found that way.

The types also exist twice, once in Go and once in `web/src/lib/types.ts`.
Type-checking the frontend against `web/tests/wire-golden.ts`, which Go writes,
catches a key that the two spell differently. Nothing checks a message when it
arrives.

## Decision

- **Every JSON message the client receives is parsed with a zod schema where
  it arrives.** That is the WebSocket handler, the HTTP API client, the
  service worker's push handler and its message handler. Nothing past that
  point sees unparsed data.
- **The schema is the type.** Each type of a received message is
  `z.infer` of its schema, so the type and its check cannot disagree. A
  message the client only sends keeps a plain TypeScript type.
- **A message that fails its schema is dropped and logged** where the
  transport has no caller to tell (WebSocket, push, posted message). An HTTP
  response that fails its schema is an error of the call, as a failed request
  is.
- **What a newer daemon may add still parses.** Unknown fields are stripped,
  and the open names of [ADR 0016](0016-approval-request-model-for-frontends.md)
  stay open. A request type, a choice id or a decider kind that this build
  does not know parses as the variant `other`, which keeps the tag value that
  the daemon sent. A user decider on a surface that this build does not know
  parses as `other` too. A requester type stays a plain string. An unknown
  WebSocket message type is dropped.
- **A default the client assumes lives in the schema**, such as an absent
  list read as empty, rather than at each read.

zod is a runtime dependency of `web/`, and the one schema library there.
Hand-written type guards were the other option; they are a schema library
written by hand, one per message, and they drift from the types the same way
casts do.

## Consequences

- A wire change shows as one logged parse error naming the field.
- The bundle and the service worker grow by zod's size. If that matters,
  `zod/mini` has the same schemas with a smaller footprint.
- The schemas still mirror the Go types by hand. Generating one from the
  other is a separate decision.
