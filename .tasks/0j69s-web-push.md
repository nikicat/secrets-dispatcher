---
status: todo
deps: [Tssg81, Tpnw02, Ts81mb, Tr1t4w, Tx0zqr, Tbe6wg]
tags: [approval, web]
---
# Web Push tells a browser of a new request

## Goal
Part of T6v68w (ADR 0025). The web UI registers a service worker and a push
subscription with its session. When a request is created, the daemon sends an
encrypted Web Push message (VAPID, RFC 8291) that carries only the request id,
its type's label and the requester's name. A subscription is stored with its
session and dropped when the session is revoked.

## Findings
- 2026-12-15, Firefox on Android, the page on the tailnet's HTTPS listener: the
  page's own `Notification` never fires while another page or app is in front.
  Android suspends the page, which sees the request only when brought back,
  after the client has given up. Web Push is the only way to reach the phone.
- A D-Bus client (`secret-tool`) gives up after about 25 s, its default reply
  timeout, and the request is cancelled. Reaching for the phone, unlocking it
  and answering fits in that only barely (18 s in one test).

## Decisions
- VAPID and RFC 8291 come from github.com/SherClockHolmes/webpush-go.
- Every live session with a subscription gets a push for each new request.
- `notification_delay` stays in the daemon, since it prevents a flood: the
  push is sent only after it, for a request that still waits. Smarter routing
  across surfaces is T71sdk.
- The notification has Approve and Deny actions, so the phone can answer
  within a D-Bus client's ~25 s; a tap opens the request.

## State
An umbrella. Tssg81 (subscriptions) comes first; Tpnw02 (sending) and Ts81mb (service
worker) build on it; Tr1t4w (e2e in CI) needs both, but starts with a spike
that can run first. Close this after the phone check: with the page
backgrounded on Firefox for Android, a `secret-tool lookup` is approved from
the notification's action.
