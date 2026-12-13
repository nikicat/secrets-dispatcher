---
status: todo
tags: [web, refactor, inline-generic-machinery]
---
# Delayed notifications use a timer table built inline

## Goal
`web/src/App.svelte` delays notifications with a hand-built table of timers: a `Map` of timeouts (:68), set in `onRequestCreated` (:146-152), deleted in the callback, and cleared in `cancelPendingNotification` (:78-84). This generic code sits among the request handlers. Done when the timer table lives in a small helper in `web/src/lib/`, with `schedule(key, ms, fn)` and `cancel(key)`, keyed by `RequestID`.

## Next
Found by unsmell run 20261209-140551 (s-10).
