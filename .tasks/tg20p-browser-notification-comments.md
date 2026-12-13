---
status: todo
tags: [web, refactor, duplicated-knowledge]
---
# The browser notification module states one rule three times

## Goal
In `web/src/lib/notifications.ts`, "notify only when the page is hidden" is
stated in three comments, and the comments "Request permission", "Focus the tab
when…" and the trailing ones on the Notification options restate the code.
Done when `showRequestNotification`'s doc owns the hidden-page rule and the
restating comments are gone.

Found by unsmell run 20261209-191115 (finding b4-10).
