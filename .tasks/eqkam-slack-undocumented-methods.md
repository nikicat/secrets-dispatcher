---
status: todo
tags: [proxy, presets]
---
# The Slack preset's undocumented methods fail check-presets.py

## Goal
`scripts/check-presets.py` checks each Slack method against its page in Slack's method reference. Thirteen methods that slackcli calls have no page, because they are the web client's undocumented methods: saved.list, saved.add, saved.update, saved.delete, messages.list, client.counts, drafts.list, drafts.create, drafts.delete, search.modules, subscriptions.thread.getView, emoji.add and emoji.remove. The check therefore always fails. Done when the preset marks these methods as undocumented and the check reports only real problems.

## Next
Options:
- Move them under their own section comment in `docs/presets/slack.yaml` ("# Undocumented web-client methods"), and have the check skip that section.
- Or keep a list of known-undocumented methods in the script.
The first keeps the fact beside the operations. Either way, a method on that list that later gets a page should be reported, so it can move out.

## Decisions
- 2026-12-08 (Tvmmvn): Slack's OpenAPI spec was archived in 2021, so methods are checked against their pages, not a spec. So there is nothing to generate the Slack preset from.
