---
status: todo
deps: [T7crx0]
tags: [httpproxy, presets]
---

# A Slack request's target is a channel id, not its name

## Goal

The Slack preset's writes (`docs/presets/slack.yaml`) use
`target: "{{.channel}}"`, which is a channel id such as `C1`. ADR 0021 says a
target is a full name that stands on its own, with `#channel` as its example.
Done when a Slack approval names the channel as `#name`.

## Next

Reuse the lookup that T7crx0 designs for GraphQL node ids: one
`conversations.info` call with the same credential before the approval, or
widen T7crx0 to "an operation declares a lookup for its target".

Found by unsmell run 20261210-125943 (finding b4-7).
