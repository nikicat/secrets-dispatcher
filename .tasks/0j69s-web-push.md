---
status: todo
deps: [Tbc3x8]
tags: [approval, web]
---
# Web Push tells a browser of a new request

## Goal
Part of T6v68w (ADR 0025). The web UI registers a service worker and a push
subscription with its session. When a request is created, the daemon sends an
encrypted Web Push message (VAPID, RFC 8291) that carries only the request id,
its type's label and the requester's name. A subscription is stored with its
session and dropped when the session is revoked.
