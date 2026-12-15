---
status: todo
tags: [docs, refactor, duplicated-knowledge]
---
# The README's Configuration block copies config.yaml.example

## Goal
`README.md`'s Configuration section (~:160) is a partial copy of `config.yaml.example`, and it has already drifted: its comments differ, and it lacks `notification_delay`, `session_idle` and `https`. Done when the README names the config path and points to `config.yaml.example` as the reference, with no copied keys.

## Next
Replace the block with a short pointer. Found by unsmell run 20261215-121042 (b5-9).
