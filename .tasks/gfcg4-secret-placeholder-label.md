---
status: todo
tags: [approval, ui]
---
# A secret with a placeholder label is shown by its path

## Goal
Some apps store items labelled `org.freedesktop.Secret.Generic` or a similar
placeholder. The secret templates' `{{or .label .path}}`
(`internal/approval/operations.yaml`) show the label whenever it is not empty,
so the request names nothing useful.
PR #30 had the frontends fall back to the `service` and `account` attributes.

## Next
- Treat a label under `org.freedesktop.Secret.` like an empty one, and build
  the name from the service and account attributes, in the daemon (ADR 0021),
  not in the frontends.
- Never cut the account short. It is part of what the user approves.
