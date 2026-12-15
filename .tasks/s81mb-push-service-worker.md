---
status: todo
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
