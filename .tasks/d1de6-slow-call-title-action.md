---
status: todo
deps: [Tpqx7w]
tags: [notification, refactor, if-forest]
---

# A slow call's notification title switches on the request's kind

## Goal

`slowUpstreamTitle` (`internal/notification/slow_upstream.go`) switches on
`payload.Type()`. Its gpg arm says "Signing commit" for every gpg request,
though tags and pushes are signed too and go through the same slow path. Done
when the title comes from the payload's action, as Tpqx7w makes the request
notification's title the action, and the switch is gone.

## Open

- The wording, such as "Waiting: Sign tag".
- Since 906e7c0 the slow gpg body shows only the repository, where it showed
  "repo: subject". Decide whether it shows the headline as the request
  notification does.

Found by unsmell run 20261210-125943 (findings b6-1, cross-6, b6-9).
