---
status: todo
tags: [web, refactor]
---
# Three request handlers repeat the same cleanup

## Goal
In `web/src/App.svelte:158-172`, `onRequestResolved`, `onRequestExpired` and `onRequestCancelled` each cancel the pending notification and remove the request from `requests`. They differ only in what they do to a focused request: resolved closes the window, the other two mark it gone. Done when one `endRequest(id)` does the shared part and each handler adds only its focus action.

## Next
Found by unsmell run 20261209-140551 (s-11).
