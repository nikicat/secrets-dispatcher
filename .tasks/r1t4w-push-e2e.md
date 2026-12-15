---
status: doing
deps: [Tpnw02, Ts81mb]
tags: [approval, web, e2e]
---
# An end-to-end test of Web Push, in CI

## Goal
Part of T0j69s. A test-only fake push service (Go, in the e2e harness) speaks
Firefox's push protocol, and Playwright's Firefox project points
`dom.push.serverURL` at it. The test subscribes a page, creates a request,
sees the notification (`registration.getNotifications()`), answers it through
the worker's click function, and sees an answered request's notification
close. CI installs Playwright's Firefox and runs the project.

## Findings
- 2026-12-15 spike: Playwright's Firefox 159 (playwright firefox v1572)
  subscribes against a fake push service and delivers a push to the service
  worker, which shows a notification that `registration.getNotifications()`
  lists. Playwright's own config (`playwright.cfg`) turns push off, so the
  project sets `dom.push.serverURL` (`ws://localhost:<port>/...`),
  `dom.push.connection.enabled`, `dom.push.testing.allowInsecureServerURL`
  and `permissions.default.desktop-notification: 1`.
- The fake service needs only `hello` (reply with a 32-hex `uaid`, status 200),
  `register` (reply with `pushEndpoint`) and `ping`; a push is a
  `notification` message with `channelID` and `version`. Firefox's own debug
  log comes out with `dom.push.loglevel: "All"` and `DEBUG=pw:browser`.
- A `subscribe()` made while Firefox's push service is still starting is lost
  and never settles. With a wait of 1 s or more before it, it succeeded 5 of 5
  times. The test needs a deterministic warm-up, not a sleep.
- Not yet checked: an encrypted payload (aes128gcm) with a VAPID key, and a
  click on the notification.

## Next
Write the fake push service in Go in the e2e harness. Make the page's
subscribe step robust to the startup race (wait for the service's `hello`,
then subscribe with a retry). Check an encrypted payload end to end once
Tpnw02 sends one.
