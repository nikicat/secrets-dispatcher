---
status: todo
tags: [approval, web, push]
---
# The "ended" push shows nothing, and browsers may charge for that

## Goal
Part of T0j69s. `web/src/sw.ts` answers an "ended" push only by closing the
request's notification, so each request costs one push that shows nothing.
Browsers police such pushes on `userVisibleOnly` subscriptions. Chrome shows
its own "updated in the background" notification once a site's budget runs
out. Firefox keeps a quota of silent pushes per subscription and may drop the
subscription when it is spent. Done when we know what Firefox for Android and
Chrome on Android do after many requests, and the "ended" push cannot cost
the subscription.

Found by unsmell run 20261215-170247 (finding b1-13).

## Next
Measure first: with the phone check of T0j69s, send 30 requests that end and
watch for the generic notification or a lost subscription. If either shows
up, options: drop the "ended" push and let a tap on a stale notification open
the request (the page says it ended), or keep it only for requests that were
shown less than a few minutes ago.
