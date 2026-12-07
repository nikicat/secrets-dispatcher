---
status: todo
deps: [T96fpt]
tags: [proxy, adr-0019, web]
---
# Refuse a request that matches no operation, and help declare it

part of Tjk1e0

## Goal
ADR 0019. A request on a route that matches no declared operation is refused unasked. The daemon shows a desktop notification about the refusal. The web UI shows the refused request as a draft operation and rule to fill in, and the `secrets-rule` skill can investigate what the request means, using the service's specs among other sources.
