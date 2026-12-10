---
status: todo
deps: [Tcd5sc]
tags: [approval, httpproxy, presets]
---
# Payloads and operations give an action, an object and a context

## Goal
Part of Tf02ak. Each payload gets `Action()`, `Object()` and `Context()` in
place of `Summary()` and `Description()`, and the type switch in
`notification.notificationMeta` goes. An operation's `summary:` and
`description:` templates become `action:`, `object:` and `context:`.

Defaults, for an operation with no template:
- the action is the operation's name;
- the object is built from the path parameters (`{owner}/{repo}` plus
  the rest);
- the context is the shown fields.

The wire, the request log (`object=` in place of `summary=`) and the API types
change along with it.

## Next
Rewrite the templates in `docs/presets/*.yaml`. After the deploy, migrate
`~/.config/secrets-dispatcher/config.yaml` too, keeping a backup.
