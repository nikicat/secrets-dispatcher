---
status: todo
tags: [web, refactor, unparsed-input]
---
# The service worker casts the messages it receives

## Goal
`web/src/sw.ts` casts a push's body to `PushMessage` and a posted message to
`ClickMessage`, with no check. A push from a newer daemon, or any message a
page of the origin posts, reaches the handlers as whatever it is. Done when
each message is parsed where it arrives, and an unknown one is dropped.

Found by unsmell run 20261215-204853 (finding b1-19).

## Next
Use what Tvtkdz picks for the WebSocket messages (a schema library or
hand-written guards), so the web client checks every message one way.
