---
status: todo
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

## Next
Spike first, before the feature: check that Playwright's patched Firefox has
push enabled and honours `dom.push.serverURL`, by subscribing against the fake
service and receiving one message. If it does not, fall back to Chromium's
`ServiceWorker.deliverPushMessage` over CDP for the worker, plus the Go tests.
