---
status: todo
deps: [Tcd5sc, T5bh87, Tpqx7w, Tkmcna, T7crx0, Thkcrq, Twsdpb, T3vgev, Tqzhxn]
tags: [approval, notification]
---

# A request says who does what to what

## Goal

A request is shown as subject, action, target and description instead of a summary
and a description. Today the notification title comes from the request type,
so every proxied call reads "HTTP request". An operation's `summary` template
also mixes the action with the thing it changes ("Merge PR owner/repo#42").

- **Subject:** the sender, meaning the process chain or a remote client such as
  `remote:symbiosis`. No payload or template spells it.
- **Action:** what is being done ("Merge PR", "Sign commit", "Post to Slack").
- **Target:** the full name of what is changed, standing on its own
  (`owner/repo#42`, `#channel`, a secret's label, `repo@branch`).
- **Description:** every other field (merge method, comment body, commit message,
  shown fields).

```
Title:  Merge PR                           ← action
Bold:   remote:symbiosis · owner/repo#42   ← subject · target
Rest:   method: squash                     ← description
```

## Decisions

- The target is a full name, not a part that the description completes. (The user
  decided this on 2026-12-10.)
- The subject is never templated, so a payload cannot forge or leave out who
  asks.

## State

The steps are filed as their own tasks:

- Tcd5sc: the ADR and the model.
- T5bh87: payloads and operation templates.
- Tpqx7w: the notification.
- Tkmcna: the web card and the CLI.
- T7crx0: an API declares lookups that name a target.
- T3vgev, Tqzhxn: Slack and Grafana targets through those lookups.
