---
status: doing
deps: [Tssg81]
tags: [approval, web, security]
---
# A service worker shows pushed requests, with Approve and Deny

## Goal
Part of T0j69s (ADR 0025). The page registers `web/public/sw.js` and
subscribes once notification permission is granted. The worker shows a
notification per pushed request (tagged by request id), closes it on the
"ended" message, posts Approve or Deny from the notification's actions with
the session cookie, and opens `?request=<id>` on a tap. One click function
serves the actions and the tap; dev builds also accept a test message that
calls it. ADR 0025 records, before the code lands, that a verdict may come
from a browser's notification.

## Decisions
- The worker is built on its own (vite.sw.config.ts) into one classic
  script, since the main build would share a chunk with it, which only a
  module worker can import, and module workers are newer than Firefox ESR 140.
- A failed action (the request ended, the session expired) opens the request.
- The test click is accepted in every build: any same-origin page can already
  post a verdict with the cookie, so the message grants nothing, and the e2e
  suite runs the production build.
- While this browser takes pushes, the page shows no notifications of its own.

## State
Written and checked (make check, e2e incl. tests/service-worker.spec.ts); not
committed. No real push is tested yet: that is Tr1t4w.

