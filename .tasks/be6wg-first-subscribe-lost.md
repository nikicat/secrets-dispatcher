---
status: todo
tags: [web, push]
---
# A subscribe that Firefox loses stalls every later push sync

## Goal
Part of T0j69s. Firefox loses the push call that starts its push client: the
promise never settles (found by Tr1t4w's e2e test, `web/tests/push.spec.ts`,
which works around it). `PushSubscriber` in `web/src/lib/push.ts` runs each
sync after the one before, so one lost subscribe stalls every later sync on
that page, and the page then shows its own notifications only. A fresh
Firefox profile, or one whose push client is not yet running, may hit it.
Done when a lost call cannot stall the subscriber.

## Next
Check on the phone first (T0j69s): turn notifications on in a fresh Firefox
for Android and see whether the subscribe settles. If it can stall, give each
sync a deadline and retry once.
