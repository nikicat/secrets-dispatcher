---
status: doing
tags: [approval, web, api]
---
# A browser session registers a Web Push subscription

## Goal
Part of T0j69s (ADR 0025). The daemon generates a VAPID key pair once and keeps
it in the state directory, and reports the public key in `GET /api/v1/status`.
A browser session stores a subscription (endpoint and keys) through
`PUT /api/v1/push` and removes it through `DELETE /api/v1/push`, on the
browser routes. Subscriptions live in a `push_subscriptions` table beside
`sessions` and go when their session is revoked or expires. Done when Go tests
cover store, routes and the cascade.
