---
status: todo
deps: [Tvtkdz]
tags: [web, refactor, unparsed-input]
---
# The service worker parses the messages it receives

## Goal
`web/src/sw.ts` casts a push's body to `PushMessage` and a posted message to
`ClickMessage`, with no check. A push from a newer daemon reaches the
handlers as whatever it is. This is about wire changes, not trust: a push is
encrypted to the browser's subscription, and only a page of the origin can
post a message. Done when each message is parsed where it arrives, and one
that fails is dropped (ADR 0029). Part of T5mx5r.

Found by unsmell run 20261215-204853 (finding b1-19).

## Next
Schemas for `PushMessage` and `ClickMessage`, parsed in the push and message
handlers.
