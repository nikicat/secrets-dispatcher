---
status: todo
tags: [web, refactor, misplaced-rule]
---
# A page notification stays open after its request ends

## Goal
When a request ends, `endRequest` in `web/src/App.svelte` (~:81-87) cancels only the delay timer of the page's own notification. A notification that `showRequestNotification` (`web/src/lib/notifications.ts`) has already shown stays open, since it asks for interaction. Done when the page closes it when its request ends.

## Next
`notifications.ts` keeps the shown Notification per request and closes it on end, beside the timer table.

Found by unsmell run 20261216-002038 (finding b2-10).
