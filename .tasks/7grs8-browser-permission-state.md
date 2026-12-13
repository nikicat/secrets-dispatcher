---
status: todo
tags: [web, refactor, speculative-generality]
---
# The browser notification module keeps a permission variable that nothing needs

## Goal
`permissionState` in `web/src/lib/notifications.ts` is module state that only
`requestPermission` writes and reads, while `isEnabled` reads
`Notification.permission`. Done when it is a local of `requestPermission` and
the module variable is gone.

Found by unsmell run 20261209-191115 (finding b4-11).
