---
status: doing
deps: [Tssg81]
tags: [approval, notification]
---
# The daemon pushes each new request to the subscribed sessions

## Goal
Part of T0j69s (ADR 0025). An `approval.Observer` sends, off the manager's
goroutine and through github.com/SherClockHolmes/webpush-go, an encrypted push
to every subscription when a request is created, after `notification_delay`
and only if the request still waits, as desktop notifications do. When a
request ends, it pushes an "ended" message so the browser closes that
request's notification. The payload carries only the request id, its type's
label and the requester's name. A 404 or 410 from the push service drops the
subscription. Done when Go tests decrypt the payload at a fake push endpoint
and check the VAPID header.

## Decisions
- A 404 or 410 drops only the subscription whose endpoint failed: the delete
  matches the session and the endpoint, so a subscription that the session set
  while the push was in flight stays (unsmell run 20261215-142207, b2-9).
