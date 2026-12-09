---
status: todo
tags: [proxy, presets]
---
# A Grafana preset, so gcx runs through the proxy

## Goal
A dev container runs `gcx` through the HTTP proxy with a placeholder token, as
`gh` and `slackcli` already do (ADR 0014, 0019). Done means
`docs/presets/grafana.yaml` declares the operations gcx calls, with reads
approved by rule, and gcx works end to end from a container.

## Open questions
- The hosts are per stack (`<stack>.grafana.net` and the Grafana Cloud API),
  so the preset's `hosts` come from the user's config.
- Which API paths gcx calls, and their auth. A service-account token sent as
  `Bearer` should fit the existing schemes.
- The container side: zxc-fleet's zxc-dev Feature needs a gcx config that
  points at the proxy and holds the placeholder.

## Next
Capture the requests gcx makes against a real stack, and list their hosts,
paths and auth.

## Related
- Tbnvbk: the Kubernetes preset, also with per-user hosts and a zxc-dev Feature config.
