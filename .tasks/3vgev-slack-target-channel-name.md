---
status: todo
deps: [T7crx0]
tags: [httpproxy, presets]
---

# A Slack request's target is a channel id, not its name

## Goal

The Slack preset's writes (`docs/presets/slack.yaml`) use
`target: "{{.body.channel}}"`, which is a channel id such as `C1`. ADR 0021 says a
target is a full name that stands on its own, with `#channel` as its example.
Done when a Slack approval names the channel as `#name`.

## Next

Add a `channel` lookup (`conversations.info`) to the Slack preset and call it
from each write's target, as T7crx0's lookups allow.

Found by unsmell run 20261210-125943 (finding b4-7).
