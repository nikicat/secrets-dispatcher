---
status: todo
tags: [approval, notification]
---
# Notifications go first to the surface the user is at

## Goal
A future feature, after T0j69s. Today every surface (desktop, each subscribed
browser) is notified at once. Instead the daemon keeps a dynamic "main"
surface, the one the user last acted on, notifies it first, and notifies the
others in order only when it does not react in time, closing the earlier
notification. Needs a design: how the main surface is chosen, the escalation
timings against a D-Bus client's ~25 s timeout, and where the order is
configured.
