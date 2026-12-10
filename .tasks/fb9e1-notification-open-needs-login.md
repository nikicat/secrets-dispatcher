---
status: todo
tags: [notification, web]
---
# Opening a request from its notification lands on a login page

## Goal
Clicking an approval notification opens `?request=ID` in the browser
(`internal/notification/handler.go:52`). Without a session cookie the page is
unauthenticated, as ADR 0006 intends, so the user has to run
`secrets-dispatcher login` before they can see the request. Done when a click
on a notification shows the request, and a pending request still has a
notification after the click.

## Decisions
- PR #31 is closed. Its one real gap stays here: after an open click
  `handleAction` forgets the notification, so a pending request is left with
  none on screen.

## Next
Decide the flow, then amend ADR 0006 and ADR 0007:
- The daemon mints a one-time login token, as `secrets-dispatcher login` does,
  and opens the login URL with the request as its target. ADR 0006 already
  accepts the argv exposure of a single-use token.
- Or the notification only offers Approve and Deny, and Open is dropped.
- Show the notification again after an open click, triggered by the server's
  `NotificationClosed` signal rather than a timer, and without dropping
  processes from the chain shown.

## Related
- Thaxg6: notifications evicted by a burst.
